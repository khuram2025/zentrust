import Assistant from "./Assistant";
import { ReactNode, useState } from "react";
import { api, can, Me } from "../api";
import { useLive } from "../live";
import { navigate, useLocation } from "../nav";
import { approvals, Count, usePending } from "../pending";
import { Err, InFrame, Page, Tabs, useLoad } from "../ui";
import { AccessTests, TestDraft } from "./AccessTests";
import Appliance from "./Appliance";
import Approvals from "./Approvals";
import Audit from "./Audit";
import Changes from "./Changes";
import Devices from "./Devices";
import PolicyObjects from "./Objects";
import { useObjects } from "./PolicyObjects";
import { CheckList, usePostureChecks } from "./Posture";
import Reach from "./Reach";
import Requests from "./Requests";
import { Gateways, RoutesPage } from "./Routes";
import { PathTest, RouteTrusts } from "./RouteTools";
import Rules from "./Rules";
import { Advanced, ApplianceTab, Integrations, SignIn } from "./Settings";
import { UpdateSummary, type UpdateFeed } from "./Updates";
import SetupKeys from "./SetupKeys";
import { CloudTab } from "./CloudSettings";
import Connections from "./Connections";
import Authentication from "./Authentication";
import LocalAccess from "./LocalAccess";
import { HealthProfiles } from "./Health";
import { Explain, FlowLog } from "./Firewall";
import { GroupsPage, UsersPage } from "./Users";

/** `count`: how much waits on the tab for someone to act. */
type Tab = { id: string; label: string; show?: boolean; count?: number; render: () => ReactNode };

/**
 * A main menu page with tabs. The tab is in the address (`?tab=`, left out for the first one), so reload,
 * Back and shared links open the same tab. The page inside a tab supplies the actions and content.
 */
function Section({ path, title, description, tabs }: { path: string; title: string; description: string; tabs: Tab[] }) {
  const { params } = useLocation();
  const shown = tabs.filter((t) => t.show !== false);
  const current = shown.find((t) => t.id === params.get("tab")) ?? shown[0];
  const bar = (
    <Tabs label={title} tabs={shown.map((t) => [t.id, t.count ? <>{t.label} <Count n={t.count} /></> : t.label])} current={current.id}
      select={(id) => navigate(id === shown[0].id ? path : path + "?tab=" + id)} />
  );
  return <InFrame key={current.id} frame={{ title, description, tabs: bar, tab: current.label }}>{current.render()}</InFrame>;
}

/** Devices, Updates: the client versions devices run and the local release channel. */
function ClientUpdates({ canEdit }: { canEdit: boolean }) {
  const feed = useLoad(() => api.get<UpdateFeed>("/updates"));
  useLive(["device_online", "device_offline"], feed.reload);
  return <Page title="Updates" description="Which client versions your devices run, and how they get new ones.">
    <Err msg={feed.error} />
    {feed.data && <UpdateSummary data={feed.data} canEdit={canEdit} reload={feed.reload} />}
  </Page>;
}

/** Devices: the list with its filters, what waits for approval, and client updates. */
export function DevicesSection({ me }: { me: Me }) {
  const { params } = useLocation();
  const { counts } = usePending();
  const devices = can(me, "devices"), keys = can(me, "keys");
  const list = <Devices canUpdate={can(me, "admins")} canRule={can(me, "rules")} canEdit={devices} canTag={keys} />;
  // one device opens on its own page, without the section's tabs
  if (params.get("device")) return list;
  return <Section path="/devices" title="Devices" description="Every enrolled device, its health, client version and access."
    tabs={[
      { id: "list", label: "Devices", render: () => list },
      { id: "approvals", label: "Approvals", count: approvals(counts), render: () => <Approvals canDevices={devices} canRoutes={keys} canMembers={can(me, "groups")} /> },
      { id: "updates", label: "Updates", render: () => <ClientUpdates canEdit={can(me, "admins")} /> },
      // keys for one network are on its Access tab; every key is here, opened from the list
      { id: "keys", label: "Setup keys", show: params.get("tab") === "keys", render: () => <SetupKeys canEdit={keys} canNetwork={can(me, "groups")} /> },
    ]} />;
}

/** Users: people, the groups rules name, and the access people ask for. */
export function UsersSection({ me }: { me: Me }) {
  const { counts } = usePending();
  return <Section path="/users" title="Users" description="People who sign in, their roles and groups, and the access they ask for."
    tabs={[
      { id: "users", label: "Users", render: () => <UsersPage me={me} /> },
      { id: "groups", label: "Groups", render: () => <GroupsPage me={me} /> },
      { id: "requests", label: "Access requests", count: counts?.requests, render: () => <Requests me={me} canDecide={can(me, "rules")} /> },
    ]} />;
}

/** Whether one connection is allowed and why, then who can reach whom overall. */
function TestAccess({ canEdit }: { canEdit: boolean }) {
  const objects = useObjects();
  const [test, write] = useState<TestDraft | null>(null);
  return <Page title="Test access" description="Whether one device can reach another and why, and who can reach whom right now.">
    <InFrame frame={{ embedded: true, tab: "Test access" }}><Explain save={canEdit ? write : undefined} /></InFrame>
    <AccessTests canEdit={canEdit} objects={objects} draft={test} setDraft={write} />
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

/** Policy: the rules for every network, the objects they name, health checks, testing what they add up to, and changes waiting for approval. */
export function Policy({ me }: { me: Me }) {
  const { counts } = usePending();
  const asked = useLocation().params.get("tab");
  const rule = can(me, "rules");
  return <Section path="/policy" title="Policy" description="Who may reach what, under which conditions, and how devices are checked."
    tabs={[
      { id: "rules", label: "Global rules", render: () => <Rules canEdit={rule} /> },
      { id: "objects", label: "Objects", render: () => <PolicyObjects canEdit={rule} /> },
      { id: "health", label: "Health checks", render: () => <HealthTab canEdit={rule} /> },
      { id: "test", label: "Test access", render: () => <TestAccess canEdit={rule} /> },
      // only while two-person approval is on or something waits; its address always works
      { id: "changes", label: "Pending changes", count: counts?.changes ?? 0, show: counts?.changes != null || asked === "changes", render: () => <Changes me={me} canDecide={rule} /> },
    ]} />;
}

/** Routing: subnets, the devices that carry them, and ways out to the internet. */
export function Routing({ me }: { me: Me }) {
  const rights = { canEdit: can(me, "keys"), owner: can(me, "admins") };
  return <Section path="/routing" title="Routing" description="Subnets and the internet through your gateways: which carries each route, and which stand by."
    tabs={[
      { id: "routes", label: "Routes", render: () => <RoutesPage {...rights} /> },
      { id: "gateways", label: "Gateways", render: () => <Gateways /> },
      { id: "exit", label: "Exit nodes", render: () => <RoutesPage {...rights} exits /> },
      { id: "path", label: "Test a path", render: () => <PathTest /> },
      { id: "trust", label: "Automatic approval", render: () => <RouteTrusts canEdit={rights.canEdit} /> },
    ]} />;
}

/** Monitor: what happened, and how devices connect right now. */
export function Monitor({ me }: { me: Me }) {
  return <Section path="/monitor" title="Monitor" description="What happened on the controller, and how devices reach each other right now."
    tabs={[
      { id: "activity", label: "Activity", render: () => <Audit /> },
      { id: "assistant", label: "Assistant", show: !!me.role, render: () => <Assistant /> },
      { id: "connections", label: "Connections", render: () => <Connections canTest={can(me, "devices")} /> },
      { id: "flows", label: "Flow log", render: () => <FlowLog canEdit={can(me, "rules")} /> },
    ]} />;
}

/** System: the appliance and the controller's own settings, in one place. */
export function System({ me }: { me: Me }) {
  const owner = can(me, "admins");
  return <Section path="/system" title="System" description="The appliance and the controller: health, sign-in, connectivity, updates and settings."
    tabs={[
      { id: "appliance", label: "Appliance", render: () => <Appliance owner={owner} /> },
      { id: "access", label: "Local access", show: owner, render: () => <LocalAccess /> },
      { id: "authentication", label: "Device MFA", show: owner, render: () => <Authentication /> },
      { id: "signin", label: "Sign-in", render: () => <SignIn canEdit={owner} /> },
      { id: "cloud", label: "Cloud and license", render: () => <CloudTab owner={owner} /> },
      { id: "updates", label: "Updates", render: () => <ApplianceTab tab="updates" title="Updates" /> },
      { id: "integrations", label: "Integrations", render: () => <Integrations canEdit={owner} /> },
      { id: "advanced", label: "Advanced", render: () => <Advanced canEdit={owner} canRule={can(me, "rules")} /> },
    ]} />;
}
