// Run from console with playwright-core on NODE_PATH and Chrome installed.
// The browser loads a synthetic page from memory. There is no controller.
const assert = require("node:assert/strict");
const { chromium } = require("playwright-core");
const path = require("node:path");
const fixture = `
import React from 'react';
import { createRoot } from 'react-dom/client';
import { RecordTable } from './src/recordTable';
import { DataTable } from './src/table';
import { MOVED } from './src/App';
import './src/style.css';
const rules = Object.freeze([{id:"b", name:"Rule 10", hits:9}, {id:"a", name:"Rule 2", hits:12}]);
window.original = () => rules.map(x => x.id);
window.legacy = (path, query) => MOVED[path](new URLSearchParams(query));
function Demo() {
  const [open, show] = React.useState("");
  return <main>
    <RecordTable id="firewall" label="Firewall rules">
      <thead><tr><th>Rule</th><th>Hits</th><th>Manage</th></tr></thead>
      <tbody>
        <tr className="builtin"><td>Default</td><td>0</td><td/></tr>
        {rules.map(r => <React.Fragment key={r.id}>
          <tr><td>{r.name}</td><td data-sort={r.hits}>{r.hits}</td><td><button onClick={() => show(r.id)}>Edit</button></td></tr>
          {open === r.id && <tr><td colSpan={3}>Editing {r.id}</td></tr>}
        </React.Fragment>)}
      </tbody>
    </RecordTable>
    <DataTable id="inventory" label="Inventory" pageSize={1} rows={rules} rowKey={r => r.id}
      columns={[{ id:"name", label:"Name", fixed:true, cell:r=>r.name, sort:r=>r.name }]} />
  </main>;
}
createRoot(document.getElementById("root")).render(<Demo/>);`;

async function run() {
  const { build } = await import("vite");
  const entry = path.resolve("test-table-fixture.jsx");
  const result = await build({configFile:false, logLevel:"error", plugins:[{
    name:"virtual-table-page", resolveId(id) { if(path.normalize(id)===entry) return entry; }, load(id) { if(path.normalize(id) === entry) return fixture; }
  }], esbuild:{jsx:"automatic"}, build:{write:false, rollupOptions:{input:entry}}});
  const script = result.output.find(f => f.isEntry).code;
  const css = result.output.find(f => f.fileName.endsWith(".css")).source;
  const browser = await chromium.launch({channel:"chrome"});
  try {
    for (const width of [1366,390]) {
      const p = await browser.newPage({viewport:{width,height:860}});
      const errors = [];
      p.on("pageerror", e => errors.push(e.message));
      p.on("console", m => { if(m.type()==="error") errors.push(m.text()); });
      p.setDefaultTimeout(2500);
      await p.route("**/*", r => r.fulfill({contentType:"text/html", body:'<style>'+css+'</style><div id="root"></div><script type="module">'+script+'</script>'}));
      const url = "http://127.0.0.1/policy?set=demo";
      await p.goto(url);
      const names = () => p.locator(".record-list tr td:first-child").allTextContents();
      const button = name => p.getByRole("button",{name,exact:true});
      await button("Rule").press("Enter");
      assert.deepEqual(await names(), ["Default","Rule 2","Rule 10"]);
      await button("Edit").first().press("Enter");
      assert.deepEqual(await names(), ["Default","Rule 2","Editing a","Rule 10"]);
      await button("Columns of firewall rules").press("Space");
      await p.getByRole("checkbox",{name:"Hits"}).press("Space");
      await p.keyboard.press("Escape");
      assert.equal(await p.evaluate(()=>document.activeElement.getAttribute("aria-label")),"Columns of firewall rules");
      const search = p.getByLabel("Search firewall rules");
      await search.fill("Rule 10");
      const shared = p.url();
      assert(shared.includes("set=demo") && shared.includes("list-firewall"));
      await p.reload();
      await search.waitFor();
      assert.deepEqual(await names(), ["Default","Rule 10"]);
      assert.equal(await button("Hits").count(),0);
      await p.goto(url.replace("demo","other"));
      await search.waitFor();
      assert.deepEqual(await names(), ["Default","Rule 2","Rule 10"]);
      assert.equal(await button("Hits").count(),0);
      await button("Reset firewall rules view").click();
      assert.deepEqual(await names(), ["Default","Rule 10","Rule 2"]);
      await p.goto(shared);
      await search.waitFor();
      assert.equal(await button("Hits").count(),0);
      await button("Reset firewall rules view").click();
      await button("Hits").press("Enter");
      await button("Hits").press("Enter");
      assert.deepEqual(await names(), ["Default","Rule 2","Rule 10"]);
      assert.deepEqual(await p.evaluate(()=>window.original()),["b","a"]);
      await button("Next").click();
      assert.equal(await p.locator('table[aria-label="Inventory"] tbody').textContent(),"Rule 2");
      await p.getByLabel("Search inventory").fill("missing");
      await p.getByText(/Nothing matches/).waitFor();
      assert.equal(await p.evaluate(()=>window.legacy("/access-rules","network=a&ruleSearch=test")),"/policy?network=a&ruleSearch=test");
      assert.equal(await p.evaluate(()=>window.legacy("/settings","tab=routing&network=a")),"/routing?network=a");
      assert(await p.evaluate(()=>document.documentElement.scrollWidth <= innerWidth));
      assert.deepEqual(errors,[]);
      await p.close();
      console.log("Table controls verified at",width);
    }
  } finally { await browser.close(); }
}
run().catch(e=>{console.error(e);process.exitCode=1;});
