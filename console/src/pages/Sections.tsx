import { ReactNode, useEffect, useState } from "react";
import { api, can, Me } from "../api";
import { useLive } from "../live";
import { navigate, useLocation } from "../nav";
import { Err, InFrame, Page, Tabs, useLoad } from "../ui";
import ApiTokens from "./ApiTokens";
import Appliance from "./Appliance";
import Audit from "./Audit";
import Changes from "./Changes";
import Devices from "./Devices";
import NetworkLock from "./NetworkLock";
import { useObjects } from "./PolicyObjects";
import { CheckList, usePostureChecks } from "./Posture";
import Reach from "./Reach";
import Requests from "./Requests";
import Rules from "./Rules";
import { ApplianceTab, General } from "./Settings";
import { UpdateSummary, type UpdateFeed } from "./Updates";
import SetupKeys from "./SetupKeys";
import Connections from "./Connections";
import LocalAccess from "./LocalAccess";
import { HealthProfiles } from "./Health";
import { Explain, FlowLog } from "./Firewall";

type Tab = { id: string; label: string; show?: boolean; render: () => ReactNode };

/**
 * A main menu page with tabs. The tab is in the address (`?tab=`, left out for the first one), so reload,
 * Back and shared links open the same tab. The page inside a tab supplies the actions and content.
 */
function Section({ path, title, description, tabs }: { path: string; title: string; description: string; tabs: Tab[] }) {
  const { params } = useLocation();
  const shown = tabs.filter((t) => t.show !== false);
  const current = shown.find((t) => t.id === params.get("tab")) ?? shown[0];
  const bar = (
    <Tabs label={title} tabs={shown.map((t) => [t.id, t.label])} current={current.id}
      select={(id) => navigate(id === shown[0].id ? path : path + "?tab=" + id)} />
  );
  return <InFrame key={current.id} frame={{ title, description, tabs: bar, tab: current.label }}>{current.render()}</InFrame>;
}

type DeviceRights = { canUpdate: boolean; canRule: boolean; canEdit: boolean; canTag: boolean; canKeys: boolean };

/** Devices, Updates: the client versions devices run and the local release channel. */
function ClientUpdates({ canEdit }: { canEdit: boolean }) {
  const feed = useLoad(() => api.get<UpdateFeed>("/updates"));
  useLive(["device_online", "device_offline"], feed.reload);
  return <Page title="Updates" description="Which client versions your devices run, and how they get new ones.">
    <Err msg={feed.error} />
    {feed.data && <UpdateSummary data={feed.data} canEdit={canEdit} reload={feed.reload} />}
  </Page>;
}

/** Devices: the list with its filters, the setup keys that enroll unattended devices, and client updates. */
export function DevicesSection(props: DeviceRights) {
  const { params } = useLocation();
  const list = <Devices canUpdate={props.canUpdate} canRule={props.canRule} canEdit={props.canEdit} canTag={props.canTag} />;
  // one device opens on its own page, without the section's tabs
  if (params.get("device")) return list;
  return <Section path="/devices" title="Devices" description="Every enrolled device, its health, client version and access. Setup keys enroll servers and other unattended devices."
    tabs={[
      { id: "list", label: "Devices", render: () => list },
      { id: "keys", label: "Setup keys", render: () => <SetupKeys canEdit={props.canKeys} /> },
      { id: "updates", label: "Updates", render: () => <ClientUpdates canEdit={props.canUpdate} /> },
    ]} />;
}

const QUIET = "zt-changes-quiet";

/**
 * Whether nothing waits for a second administrator and two-person approval is off: null until known.
 * A failed check counts as not quiet, so the tab shows rather than hides.
 */
function useQuiet(me: Me) {
  // start from what this browser saw last, so the tab neither flashes in nor out; unknown on a first visit
  const [quiet, setKnown] = useState<boolean | null>(() => {
    const seen = localStorage.getItem(QUIET);
    return seen === null ? null : seen === "1";
  });
  const setQuiet = (q: boolean) => { localStorage.setItem(QUIET, q ? "1" : "0"); setKnown(q); };
  const { pathname } = useLocation();
  useEffect(() => {
    if (!me.role) return;
    let live = true;
    const check = () =>
      Promise.all([api.get<{ two_person_approval: boolean }>("/settings"), api.get<{ state: string }[]>("/changes")])
        .then(([s, c]) => live && setQuiet(!s.two_person_approval && !c.some((x) => x.state === "pending")))
        .catch(() => live && setQuiet(false));
    check();
    const timer = window.setInterval(check, 30000);
    return () => { live = false; window.clearInterval(timer); };
  }, [pathname, me.role]);
  return quiet;
}

function ReachTab({ canEdit }: { canEdit: boolean }) {
  const objects = useObjects();
  return <Page title="Reach" description="Who can reach whom right now, after every rule, schedule and health check.">
    <InFrame frame={{ embedded: true, tab: "Reach" }}><Explain /></InFrame>
    <Reach canEdit={canEdit} networks={objects.networks} />
  </Page>;
}

/** Health checks and the profiles that group them, on one tab. */
function HealthTab({ canEdit }: { canEdit: boolean }) {
  const checks = usePostureChecks();
  return <Page title="Health checks" description="What devices are checked for, and the profiles networks require.">
    <InFrame frame={{ embedded: true, tab: "Health checks" }}>
      <CheckList canEdit={canEdit} checks={checks} />
      <HealthProfiles canEdit={canEdit} checks={checks} />
    </InFrame>
  </Page>;
}

/** Policy: firewall rules, what they add up to, health checks, access requests and changes waiting for approval. */
export function Policy({ me }: { me: Me }) {
  const quiet = useQuiet(me);
  const asked = useLocation().params.get("tab");
  const rule = can(me, "rules");
  return <Section path="/policy" title="Policy" description="Who may reach what, under which conditions, and how devices are checked."
    tabs={[
      { id: "rules", label: "Firewall rules", render: () => <Rules canEdit={rule} /> },
      { id: "reach", label: "Reach", render: () => <ReachTab canEdit={rule} /> },
      { id: "health", label: "Health checks", render: () => <HealthTab canEdit={rule} /> },
      { id: "requests", label: "Access requests", render: () => <Requests me={me} canDecide={rule} /> },
      // only while two-person approval is on or something waits; its address always works
      { id: "changes", label: "Pending changes", show: quiet === false || asked === "changes", render: () => <Changes me={me} canDecide={rule} /> },
    ]} />;
}

/** Monitor: what happened, and how devices connect right now. */
export function Monitor({ me }: { me: Me }) {
  return <Section path="/monitor" title="Monitor" description="What happened on the controller, and how devices reach each other right now."
    tabs={[
      { id: "activity", label: "Activity", render: () => <Audit /> },
      { id: "connections", label: "Connections", render: () => <Connections /> },
      { id: "flows", label: "Flow log", render: () => <FlowLog canEdit={can(me, "rules")} /> },
    ]} />;
}

/** System: the appliance and the controller's own settings, in one place. */
export function System({ me }: { me: Me }) {
  const owner = can(me, "admins");
  const service = (id: string, label: string): Tab => ({ id, label, render: () => <ApplianceTab tab={id} title={label} /> });
  return <Section path="/system" title="System" description="The appliance and the controller: health, network ports, settings, sign-in, connectivity, updates and keys."
    tabs={[
      { id: "appliance", label: "Appliance", render: () => <Appliance owner={owner} /> },
      { id: "access", label: "Local access", show: owner, render: () => <LocalAccess /> },
      { id: "general", label: "General", render: () => <General canEdit={owner} canRule={can(me, "rules")} part="general" /> },
      { id: "signin", label: "Sign-in", render: () => <General canEdit={owner} part="signin" /> },
      service("cloud", "Cloud connectivity"),
      service("updates", "Updates"),
      service("license", "License"),
      { id: "tokens", label: "API tokens", render: () => <ApiTokens canEdit={owner} /> },
      { id: "lock", label: "Network lock", render: () => <NetworkLock canEdit={owner} /> },
    ]} />;
}
