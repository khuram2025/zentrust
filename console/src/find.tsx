// Search over the whole console: every page and setting by name, and the networks, devices, people, rules and
// routes by what they are called. Opens from the top bar or with Ctrl+K; the lists load when it opens.
import { KeyboardEvent, useEffect, useMemo, useRef, useState } from "react";
import { api, can, Device, Group, Me, Rule, RouteView, User } from "./api";
import { Icon } from "./icons";
import { navigate } from "./nav";

type Hit = { kind: string; icon: string; name: string; info?: string; words?: string; href: string; owner?: boolean };

const page = (name: string, href: string, words = "", info = ""): Hit => ({ kind: "Pages", icon: "overview", name, href, words, info });
const setting = (name: string, href: string, words = ""): Hit => ({ kind: "Settings", icon: "settings", name, href, words, info: "System" });

const PAGES: Hit[] = [
  page("Overview", "/overview", "attention home dashboard"),
  page("Networks", "/networks"),
  page("Devices", "/devices", "clients machines"),
  page("Approvals", "/devices?tab=approvals", "waiting pending join request", "Devices"),
  page("Client updates", "/devices?tab=updates", "versions upgrade", "Devices"),
  page("Setup keys", "/devices?tab=keys", "enroll server unattended invite", "Devices"),
  page("Users", "/users", "people accounts roles"),
  page("Groups", "/users?tab=groups", "teams", "Users"),
  page("Access requests", "/users?tab=requests", "just in time jit", "Users"),
  page("Global rules", "/policy", "firewall policy allow deny isolate", "Policy"),
  page("Objects", "/policy?tab=objects", "reusable lists address service device group alias", "Policy"),
  page("Draft of the global rules", "/policy?view=draft", "publish review", "Policy"),
  page("History of the global rules", "/policy?view=history", "versions roll back undo restore", "Policy"),
  page("Health checks", "/policy?tab=health", "posture profiles compliance", "Policy"),
  page("Test access", "/policy?tab=test", "reach explain simulator can connect saved access tests", "Policy"),
  page("Pending changes", "/policy?tab=changes", "two-person approval", "Policy"),
  page("Routes", "/routing", "subnet routing", "Routing"),
  page("Gateways", "/routing?tab=gateways", "subnet router", "Routing"),
  page("Exit nodes", "/routing?tab=exit", "internet full tunnel", "Routing"),
  page("Test a path", "/routing?tab=path", "which way traffic goes trace gateway overlap", "Routing"),
  page("Automatic route approval", "/routing?tab=trust", "trusted tag gateway auto approve", "Routing"),
  page("Activity", "/monitor", "audit log trail history", "Monitor"),
  page("Connections", "/monitor?tab=connections", "topology paths direct relay peer", "Monitor"),
  page("Flow log", "/monitor?tab=flows", "traffic hits", "Monitor"),
  page("Appliance", "/system", "status health disk backup", "System"),
  setting("Network ports", "/system?section=interfaces", "interfaces management address ethernet lan"),
  { ...setting("Local access", "/system?tab=access", "firewall console https 9443 ssh ping allowed addresses management"), owner: true },
  setting("Console sign-in and MFA", "/system?tab=signin&section=console-signin", "authenticator password length"),
  setting("Console address and sessions", "/system?tab=signin&section=console", "url timeout sign-out idle"),
  setting("Enrolling devices", "/system?tab=signin&section=enrolment", "device approval require authenticator access end expiry renew days"),
  setting("Single sign-on", "/system?tab=signin&section=oidc", "oidc openid sso entra okta google identity provider"),
  setting("Cloud connectivity", "/system?tab=cloud", "zentryc discovery tunnel gateway health connected devices"),
  setting("Direct access", "/system?tab=cloud&section=direct", "controller address lan private public port forward without gateway"),
  setting("License", "/system?tab=cloud&section=license", "trial plan expiry"),
  setting("Software updates", "/system?tab=updates", "upgrade release appliance backup"),
  setting("SIEM forwarding", "/system?tab=integrations&section=siem", "syslog logs collector flow"),
  setting("Backups and storage", "/system?tab=appliance&section=upkeep", "maintenance backup failed missed disk space free license update expiry"),
  setting("Notifications", "/system?tab=integrations&section=notices", "webhook email alert slack teams mail smtp"),
  setting("API tokens", "/system?tab=integrations&section=tokens", "automation terraform script"),
  setting("Device timing and limits", "/system?tab=advanced&section=devices", "map lifetime health interval just in time longest"),
  setting("Private DNS", "/system?tab=advanced&section=dns", "names domain"),
  setting("Two-person approval", "/system?tab=advanced&section=changes", "change approval"),
  setting("Lockdown on devices", "/system?tab=advanced&section=lockdown", "kill switch lan"),
  setting("Flow reporting", "/system?tab=advanced&section=flows", "log retention days"),
  setting("Network lock", "/system?tab=advanced&section=lock", "signing keys zt-lock"),
  page("My devices", "/my-devices", "download add device code"),
  page("Request access", "/request-access"),
  page("Sign-in and passkeys", "/account", "password account"),
];
const ORDER = ["Networks", "Devices", "Users", "Groups", "Rules", "Routes", "Pages", "Settings"];
const PER_KIND = 6;

/** Everything there is to find for this person; a list their role may not read is simply not searched. */
async function load(me: Me): Promise<Hit[]> {
  const list = <T,>(path: string) => api.get<T[]>(path).catch(() => [] as T[]);
  const [nets, devices, users, groups, rules, routes] = await Promise.all([
    list<{ id: string; name: string; description: string; pool: string }>("/networks"), list<Device>("/devices"), list<User>("/users"),
    list<Group>("/groups"), list<Rule>("/rules"), api.get<{ routes: RouteView[] }>("/routes").then((r) => r.routes).catch(() => [] as RouteView[]),
  ]);
  const edit = can(me, "rules");
  const seen = new Set<string>();
  return [
    ...nets.map((n): Hit => ({ kind: "Networks", icon: "networks", name: n.name, info: n.pool || n.id, words: n.id + " " + n.description, href: "/networks?id=" + n.id })),
    ...devices.map((d): Hit => ({ kind: "Devices", icon: "devices", name: d.name, info: d.ip + (d.user ? " · " + d.user : ""),
      words: [d.id, d.os, d.dns_name, d.state, ...d.tags].join(" "), href: "/devices?device=" + d.id })),
    ...users.map((u): Hit => ({ kind: "Users", icon: "users", name: u.username, info: u.display_name, words: u.groups.join(" "), href: "/users?user=" + u.id })),
    ...groups.map((g): Hit => ({ kind: "Groups", icon: "users", name: g.display_name || g.name, words: g.name + " " + g.description, href: "/users?tab=groups&group=" + encodeURIComponent(g.name) })),
    ...rules.map((r): Hit => ({ kind: "Rules", icon: "rules", name: r.name, info: (r.network && nets.find((n) => n.id === r.network)?.name) || "All networks",
      words: [r.action, ...r.ports].join(" "), href: edit ? "/policy?edit=" + r.id : r.network ? "/policy?set=" + r.network : "/policy" })),
    // one entry per destination, whichever gateways carry it
    ...routes.filter((r) => !seen.has(r.destination) && !!seen.add(r.destination)).map((r): Hit => ({ kind: "Routes", icon: "routing",
      name: r.kind === "exit" ? "Internet exit" : r.destination, info: r.gateway_name, words: r.destination + " " + (r.network_name ?? ""),
      href: r.kind === "exit" ? "/routing?tab=exit" : "/routing?q=" + encodeURIComponent(r.destination) })),
  ];
}

/** How well `h` fits, lower is better; null when a word is missing. Names count before the rest. */
function rank(h: Hit, q: string): number | null {
  const name = h.name.toLowerCase(), all = (name + " " + (h.info ?? "") + " " + (h.words ?? "")).toLowerCase();
  if (!q.split(/\s+/).every((w) => all.includes(w))) return null;
  return name === q ? 0 : name.startsWith(q) ? 1 : name.includes(q) ? 2 : 3;
}

export function Finder({ me }: { me: Me }) {
  const [open, setOpen] = useState(false);
  const [q, type] = useState("");
  const [at, move] = useState(0);
  const [found, setFound] = useState<Hit[]>([]);
  const box = useRef<HTMLDialogElement>(null);
  const mac = /mac/i.test(navigator.platform);
  useEffect(() => {
    const key = (e: globalThis.KeyboardEvent) => {
      if (e.key.toLowerCase() !== "k" || !(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey) return;
      // a question that is open is answered first
      if (document.querySelector("dialog[open]:not(.finder)")) return;
      e.preventDefault();
      setOpen((o) => !o);
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);
  useEffect(() => {
    if (!open) return;
    let live = true;
    const back = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const d = box.current;
    d?.showModal();
    load(me).then((hits) => live && setFound(hits));
    // cleared on the way out, so what is typed the moment it opens again is kept
    return () => { live = false; type(""); if (d?.open) d.close(); back?.focus(); };
  }, [open, me]);

  const text = q.trim().toLowerCase();
  const groups = useMemo(() => {
    if (!text) return [["Pages", PAGES.filter((h) => h.kind === "Pages" && !h.href.includes("?"))]] as [string, Hit[]][];
    const scored = [...found, ...PAGES.filter((h) => !h.owner || can(me, "admins"))].map((h) => [h, rank(h, text)] as const).filter((x): x is readonly [Hit, number] => x[1] !== null);
    const best = (kind: string) => Math.min(...scored.filter(([h]) => h.kind === kind).map(([, r]) => r));
    return ORDER.filter((k) => scored.some(([h]) => h.kind === k))
      // an exact name comes first whatever it names
      .sort((a, b) => best(a) - best(b) || ORDER.indexOf(a) - ORDER.indexOf(b))
      .map((k) => [k, scored.filter(([h]) => h.kind === k).sort((a, b) => a[1] - b[1] || a[0].name.localeCompare(b[0].name)).slice(0, PER_KIND).map(([h]) => h)] as [string, Hit[]]);
  }, [text, found, me]);
  const flat = groups.flatMap(([, hits]) => hits);
  const current = Math.min(at, flat.length - 1);
  useEffect(() => move(0), [text]);
  useEffect(() => { box.current?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: "nearest" }); }, [current, text]);
  const go = (h: Hit | undefined) => { if (!h) return; setOpen(false); navigate(h.href); };
  const key = (e: KeyboardEvent) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      if (flat.length) move((current + (e.key === "ArrowDown" ? 1 : flat.length - 1)) % flat.length);
    } else if (e.key === "Enter") { e.preventDefault(); go(flat[current]); }
    // an open side panel underneath stays open
    else if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); setOpen(false); }
  };
  return <>
    <button type="button" className="find-button" aria-haspopup="dialog" onClick={() => setOpen(true)}>
      <Icon name="search" size={15} /><span>Search</span><kbd>{mac ? "⌘K" : "Ctrl K"}</kbd>
    </button>
    {open && <dialog ref={box} className="finder" aria-label="Search the console" onKeyDown={key}
      onCancel={(e) => { e.preventDefault(); setOpen(false); }} onClick={(e) => e.target === e.currentTarget && setOpen(false)}>
      <div className="search">
        <Icon name="search" size={17} />
        <input autoFocus role="combobox" aria-label="Search the console" aria-expanded="true" aria-controls="find-list"
          aria-activedescendant={flat.length ? "find-" + current : undefined} autoComplete="off" spellCheck={false}
          placeholder="Network, device, user, rule, route or setting" value={q} onChange={(e) => type(e.target.value)} />
      </div>
      <div id="find-list" role="listbox" aria-label="Results">
        {groups.map(([kind, hits]) => (
          <div key={kind} role="group" aria-label={kind}>
            <h3>{kind}</h3>
            {hits.map((h) => {
              const i = flat.indexOf(h);
              return (
                <div key={h.href + h.name} id={"find-" + i} role="option" aria-selected={i === current} onMouseMove={() => i !== current && move(i)} onClick={() => go(h)}>
                  <Icon name={h.icon} size={16} /><span>{h.name}</span>{h.info && <small>{h.info}</small>}
                </div>
              );
            })}
          </div>
        ))}
        {!flat.length && <p className="empty">Nothing is called that.</p>}
      </div>
    </dialog>}
  </>;
}
