// node --test console/e2e/control-path.mjs (Node 22.18+)
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  CONTROL_PATH, addressList, controlLine, countedOn, dropped, fallbackText, mergeList, namedBy, reachOf, routerText, tunnelsOf, withheldText,
} from "../src/pages/controlPath.ts";

const seen = (path, reported = null, address = null) => ({ path, address, heard: 1000, reported });
const view = (devices, o = {}) => {
  const count = (p) => Object.values(devices).filter((d) => d.path === p).length;
  return { settings: { lan: true, private: [], public: [] }, endpoints: [], withheld: null, devices,
    clients: { connected: Object.keys(devices).length, lan: count("lan"), wan: count("wan"), gateway: count("gateway") }, ...o };
};
const device = (id, o = {}) => ({ id, online: true, control_source: { kind: "local_proxy" }, ...o });

test("each connected device counts once, and a path nobody knows is not hidden", () => {
  const all = reachOf(view({ a: seen("lan"), b: seen("lan"), c: seen("wan"), d: seen("gateway"), e: seen("unknown") }));
  assert.deepEqual([all.connected, all.lan, all.wan, all.gateway, all.unknown], [5, 2, 1, 1, 1]);
  assert.equal(all.note, "");
  assert.match(reachOf(view({})).note, /No device is connected/);
  assert.match(reachOf(view({ a: seen("lan") })).note, /No device uses a gateway now\. That is normal/);
  assert.match(reachOf(view({ a: seen("gateway") })).note, /Every connected device uses a gateway/);
  // counts from a controller that says less than it lists do not go below zero
  assert.equal(reachOf({ ...view({}), clients: { connected: 1, lan: 2, wan: 0, gateway: 0 } }).unknown, 0);
});

test("a gateway is credited only with devices that use one now and name it", () => {
  const v = view({
    a: seen("gateway", { path: "gateway", gateway: "gw-example-1" }),
    b: seen("gateway", { path: "gateway", gateway: "gw-example-2" }),
    c: seen("gateway"), // an older client says nothing
    d: seen("lan", { path: "gateway", gateway: "gw-example-1" }), // moved since its last report
  });
  assert.deepEqual(namedBy(v, "gw-example-1"), { count: 1, silent: 1 });
  assert.deepEqual(namedBy(v, "GW-Example-2"), { count: 1, silent: 1 });
  assert.deepEqual(namedBy(v, "gw-example-3"), { count: 0, silent: 1 });
  // nobody who uses a gateway names it: not known, which is not zero
  assert.deepEqual(namedBy(view({ a: seen("gateway") }), "gw-example-1"), { count: null, silent: 1 });
  assert.deepEqual(namedBy(view({ a: seen("lan") }), "gw-example-1"), { count: 0, silent: 0 });
});

const row = (host, o = {}) => ({ host, primary: false, online: true, latency_ms: 20, ready: 18, clients: 0, ...o });

test("an older controller's single count names the gateway it is from", () => {
  const rows = [row("gw-example-1", { primary: true }), row("gw-example-2", { clients: 2 })];
  // before 0.0.65 the count was the primary's own, whatever the others had
  assert.equal(countedOn({ clients: 0, gateways: rows }), "gw-example-1");
  assert.equal(countedOn({ clients: 2, gateways: rows }), "gw-example-2");
  assert.equal(countedOn({ clients: 2, gateways: [{ ...rows[0], online: false }, rows[1]] }), "gw-example-2");
  assert.equal(countedOn({ clients: 7, gateways: rows }), null);
  assert.equal(countedOn({ clients: 1 }), null);
});

test("tunnels add up over gateways, but one gateway's numbers are never shown as the total", () => {
  const full = { busy: 2, available: 16, limit: 256, capacity_rejections: 1 };
  const both = tunnelsOf({ ready: 36, gateways: [row("gw-example-1", { ...full, primary: true }), row("gw-example-2", { ...full, available: 0, busy: 18 }), row("gw-example-3", { online: false, ready: 0 })] });
  assert.deepEqual(both, { open: 36, waiting: 16, busy: 20, limit: 256, rejected: 2, of: "", dry: ["gw-example-2"] });
  // an older appliance knows them for the gateway that answered only
  const one = tunnelsOf({ ready: 36, busy: 2, available: 0, limit: 256, capacity_rejections: 0, gateways: [row("gw-example-1", { primary: true }), row("gw-example-2")] });
  assert.deepEqual(one, { open: 36, waiting: 0, busy: 2, limit: 256, rejected: 0, of: "gw-example-1", dry: ["gw-example-1"] });
  assert.deepEqual(tunnelsOf({ ready: 4 }), { open: 4, of: "", dry: [] });
});

test("a device's line follows the controller and takes details from a report that fits", () => {
  const report = { path: "gateway", gateway: "gw-example-1", rtt_us: 31000, since: 900, fallback: "timed_out" };
  const via = controlLine(view({ a: seen("gateway", report) }), device("a"));
  assert.equal(via.text, CONTROL_PATH.gateway[1]);
  assert.deepEqual([via.gateway, via.rtt_us, via.since], ["gw-example-1", 31000, 900]);
  assert.match(via.why, /does not answer/);
  assert.match(via.fix, /firewall/);

  // the device moved to a direct path and its report is from before: no stale gateway, latency or reason
  const moved = controlLine(view({ a: seen("lan", report, "10.0.0.7") }), device("a"));
  assert.equal(moved.text, CONTROL_PATH.lan[1]);
  assert.equal(moved.address, "10.0.0.7");
  assert.deepEqual([moved.gateway, moved.rtt_us, moved.since, moved.why], [undefined, undefined, undefined, undefined]);
  assert.match(moved.note, /what the controller sees/);

  // a router on the way may rewrite the address, so both can be right; and a direct path needs no reason
  const nat = controlLine(view({ a: seen("lan", { path: "wan", rtt_us: 900, fallback: "unstable" }) }), device("a"));
  assert.deepEqual([nat.text, nat.rtt_us, nat.why, nat.note], [CONTROL_PATH.lan[1], 900, undefined, undefined]);
  // the enrolled address may be either
  for (const path of ["lan", "wan", "gateway"])
    assert.equal(controlLine(view({ a: seen(path, { path: "enrolled", rtt_us: 5 }) }), device("a")).rtt_us, 5, path);
  assert.match(controlLine(view({ a: seen("gateway") }), device("a")).note, /0\.0\.65/);
});

test("a device that is away or silent does not keep its last path as if it were current", () => {
  const gone = controlLine(view({}), device("a", { online: false }));
  assert.deepEqual([gone.badge, gone.text], ["", "Not connected"]);
  // the two answers are a moment apart
  assert.equal(controlLine(view({}), device("a")).text, CONTROL_PATH.unknown[1]);
  const silent = controlLine(view({ a: seen("lan", { path: "lan", rtt_us: 900 }) }), device("a", { control_source: { kind: "stale" } }));
  assert.deepEqual([silent.badge, silent.text, silent.rtt_us], ["pending", "No recent answer", undefined]);
  assert.match(silent.help, new RegExp(CONTROL_PATH.lan[1].toLowerCase()));
  assert.equal(controlLine(view({ a: seen("unknown", { path: "gateway", gateway: "gw-example-1" }) }), device("a")).gateway, undefined);
  assert.equal(controlLine(view({ a: seen("satellite") }), device("a")).text, CONTROL_PATH.unknown[1]);
});

test("the control path has words of its own, and every known reason has a cause and a remedy", () => {
  for (const [, text] of Object.values(CONTROL_PATH)) assert.doesNotMatch(text, /^(Direct|Relayed|Mixed|Offline|No report)$/);
  const reasons = ["no_address", "refused", "unreachable", "timed_out", "wrong_identity", "inside_tunnel", "failed", "unstable"];
  assert.equal(new Set(reasons.map((r) => fallbackText(r)[0])).size, reasons.length);
  const held = ["off", "no_address", "not_registered", "license_ended", "unreadable"];
  assert.equal(new Set(held.map((r) => withheldText(r)[0])).size, held.length);
  for (const [why, fix] of [...reasons.map((r) => fallbackText(r)), ...held.map(withheldText)]) assert.ok(why.endsWith(".") && fix.endsWith("."), why);
  // from a newer client or controller; names every object has are not reasons
  for (const later of ["unknown", "orbit", "constructor", "toString"]) {
    assert.match(fallbackText(later)[0], /does not know/);
    assert.match(withheldText(later)[0], /does not know/);
  }
});

test("addresses need a port, and the controller judges the rest", () => {
  assert.deepEqual(addressList(""), { list: [] });
  assert.deepEqual(addressList(" 10.9.0.5:8443,\n10.9.0.6:443 "), { list: ["10.9.0.5:8443", "10.9.0.6:443"] });
  for (const bad of ["10.9.0.5", "10.9.0.5:0", "10.9.0.5:65536", "10.9.0.256:1", "010.9.0.5:1", "gw-example:8443", "[fd00::1]:8443", "https://10.9.0.5:8443"])
    assert.match(addressList(bad).problem, /IPv4 address with its port/, bad);
  assert.match(addressList("10.9.0.5:1 10.9.0.5:1").problem, /twice/);
  assert.match(addressList("10.9.0.5:1 10.9.0.5:2 10.9.0.5:3").problem, /at most 2/);
});

test("an address that is saved but not given to devices is named", () => {
  const settings = { lan: true, private: ["10.9.0.5:8443"], public: ["198.51.100.7:8443", "198.51.100.8:8443"] };
  const given = ["10.0.0.5:8443", "10.9.0.5:8443", "198.51.100.7:8443"].map((addr) => ({ kind: "lan", addr }));
  assert.deepEqual(dropped({ ...view({}), settings, endpoints: given }), ["198.51.100.8:8443"]);
  // with a reason for giving none, that reason is enough
  assert.deepEqual(dropped({ ...view({}), settings, endpoints: [], withheld: "license_ended" }), []);
});

test("what helps depends on the addresses that devices are told", () => {
  const told = (kind, withheld = null) => ({ endpoints: kind ? [{ kind, addr: "198.51.100.7:8443" }] : [], withheld });
  for (const reason of ["timed_out", "unreachable"]) {
    assert.match(fallbackText(reason, told("lan"))[1], /normal away from/);
    assert.match(fallbackText(reason, told("wan"))[1], /port is forwarded/);
  }
  assert.match(fallbackText("no_address", told(null, "license_ended"))[0], /license ended/);
  assert.match(fallbackText("no_address", told("lan"))[1], /next network map/);
  assert.match(fallbackText("no_address")[1], /Direct access/);
});

test("two owners who edit the same list both keep their change", () => {
  assert.deepEqual(mergeList([], ["10.9.0.5:8443"], ["10.9.0.6:8443"]), ["10.9.0.6:8443", "10.9.0.5:8443"]);
  assert.deepEqual(mergeList(["a", "b"], ["a"], ["a", "b", "c"]), ["a", "c"]);
  assert.deepEqual(mergeList(["a", "b"], ["a", "b", "d"], ["a"]), ["a", "d"]);
  assert.deepEqual(mergeList(["a"], [], []), []);
});

test("a router address that did not fit is named", () => {
  const settings = { lan: true, private: [], public: [], router_port: true }, router_port = { state: "mapped", addr: "198.51.100.9:40123" };
  assert.deepEqual(dropped({ ...view({}), settings, router_port, endpoints: [{ kind: "lan", addr: "10.0.0.5:8443" }] }), ["198.51.100.9:40123"]);
  assert.deepEqual(dropped({ ...view({}), settings, router_port, endpoints: [{ kind: "wan", addr: "198.51.100.9:40123" }] }), []);
  assert.match(routerText({ state: "off" }, true), /Asking/);
});

test("the router's answer is told only by a controller that asks it", () => {
  assert.equal(routerText(undefined), "");
  assert.equal(routerText({ state: "off" }), "");
  assert.match(routerText({ state: "mapped", addr: "198.51.100.7:40123" }), /198\.51\.100\.7:40123/);
  for (const state of ["asking", "not_public", "refused", "later"]) assert.ok(routerText({ state }), state);
});
