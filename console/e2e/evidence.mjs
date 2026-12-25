// node --test console/e2e/evidence.mjs (Node 22.18+)
import { test } from "node:test";
import assert from "node:assert/strict";
import { inventorySummary, lookup } from "../src/pages/evidence.ts";

test("inventory distinguishes unavailable evidence, empty reports and expired snapshots", () => {
  assert.deepEqual(inventorySummary(null), { label: "No report", fresh: false });
  const report = { collected_at: 1000, software: [] };
  assert.equal(inventorySummary(report, 1400).label, "No entries reported");
  report.software.push({ version: "" });
  assert.deepEqual(inventorySummary(report, 8199), { label: "1 reported", fresh: true });
  assert.deepEqual(inventorySummary(report, 8200), { label: "Stale report", fresh: false });
  assert.deepEqual(inventorySummary(report, 1), { label: "Time unknown", fresh: false });
});

test("assistant uses selected records, links to current pages and propagates permission failures", async () => {
  const calls = [];
  const device = { id:"test", os:"windows", state:"approved", name:"Example", limited_by: [],
    advertised_routes:["192.0.2.0/24"], approved_routes:[] };
  const api = { get: async path => {
    calls.push(path);
    if (path === "/devices") return [device];
    if (path === "/devices/test/inventory") return null;
    if (path === "/audit?limit=1") return [{ seq:42, at:80, action:"login" }];
    throw new Error("Unexpected request " + path);
  }};
  const ask = topic => lookup(topic, "test", api, String);
  assert.equal((await ask("A")).links[0][1], "/devices?device=test&tab=access");
  assert.match((await ask("B")).detail, /No report/);
  assert.equal((await ask("C")).links[1][1], "/routing?tab=path");
  assert.match((await ask("D")).detail, /No client report/);
  assert.match((await ask("E")).detail, /#42/);
  const before = calls.length;
  assert.equal((await ask("F")).links[0][1], "/policy?tab=test");
  assert.equal((await ask("https://invalid.example")).heading, "Choose a topic");
  assert.equal(calls.length, before);
  await assert.rejects(lookup("B", "gone", api, String), /no longer listed/);
  await assert.rejects(lookup("B", "test", { get: async () => { throw new Error("Forbidden"); } }, String), /Forbidden/);
});
