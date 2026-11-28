// Run: node tests/js/test_buildgraph.js  (no dependencies; synthetic data only)
// Loads static/js/script.js in a sandbox with minimal DOM/jQuery stubs and checks buildGraph.
"use strict";
const fs = require("fs");
const path = require("path");
const vm = require("vm");
const assert = require("assert");

const src = fs.readFileSync(path.join(__dirname, "..", "..", "static", "js", "script.js"), "utf8");
const checkboxes = { "darkSwitch": false, "rankMode": false, "label-count": true, "label-type": false, "label-authname": false };
const sandbox = {
  console,
  document: {
    cookie: "",
    getElementById: (id) => ({ checked: !!checkboxes[id], value: "", addEventListener() {} }),
    addEventListener() {},
    querySelectorAll: () => [],
  },
  window: {},
  $: Object.assign(() => ({ ready() {}, on() {} }), { grep: (arr, fn) => arr.filter(fn) }),
  setTimeout, clearTimeout,
};
sandbox.window = sandbox;
vm.createContext(sandbox);
vm.runInContext(src, sandbox);

// neo4j-driver 4.4 Integer stand-in
const int = (n) => ({ low: n, high: 0, toString: () => String(n) });
const user = (id, name) => ({ identity: int(id), labels: ["Username"], properties: { user: name, rank: 0.5, rights: "user", status: "-" } });
const host = (id, ip) => ({ identity: int(id), labels: ["IPAddress"], properties: { IP: ip, rank: 0.5, hostname: ip } });
const event = (id, start, end, props) => ({ identity: int(id), start: int(start), end: int(end), type: "Event",
  properties: Object.assign({ id: 4624, logintype: 3, status: "-", authname: "NTLM", count: 1, substatus: "-" }, props) });

// 1) node id 1000 and relationship id 100 used to map to the same element id (1100)
let g = { nodes: [], edges: [] };
const u = user(1000, "ana"), h = host(7, "192.0.2.1");
g = sandbox.buildGraph(g, [u, event(100, 7, 1000, {}), h], "noRoot");
const ids = g.nodes.map((n) => n.data.id).concat(g.edges.map((e) => e.data.id));
assert.strictEqual(new Set(ids).size, ids.length, "element ids must be unique");
assert.strictEqual(g.nodes.length, 2);
assert.strictEqual(g.edges.length, 1);

// 2) same relationship pair returned in both orientations + another date: one edge, summed count
g = { nodes: [], edges: [] };
const e1 = event(200, 7, 1000, { count: 2 });   // (192.0.2.1)->(ana), date 1
const e2 = event(201, 7, 1000, { count: 3 });   // same pair, date 2
g = sandbox.buildGraph(g, [u, e1, h], "noRoot");   // user-first orientation
g = sandbox.buildGraph(g, [h, e1, u], "noRoot");   // reverse orientation of the same relationship
g = sandbox.buildGraph(g, [h, e2, u], "noRoot");   // second date, reverse orientation
assert.strictEqual(g.edges.length, 1, "one merged edge expected");
assert.strictEqual(g.edges[0].data.count, 5, "2 + 3, the reverse orientation must not be counted again");
assert.strictEqual(g.edges[0].data.source, "n7");
assert.strictEqual(g.edges[0].data.target, "n1000");

// 3) 4625 SubStatus keeps spraying and enumeration apart
g = { nodes: [], edges: [] };
g = sandbox.buildGraph(g, [u, event(300, 7, 1000, { id: 4625, status: "0xc000006d", substatus: "0xc000006a" }), h], "noRoot");
g = sandbox.buildGraph(g, [u, event(301, 7, 1000, { id: 4625, status: "0xc000006d", substatus: "0xc0000064" }), h], "noRoot");
assert.strictEqual(g.edges.length, 2, "different SubStatus must not merge");

// 4) wall-clock parsing is independent of the browser time zone
assert.strictEqual(sandbox.wallClockEpoch("2026-03-29 01:00:00"), 1774746000);
assert.strictEqual(sandbox.wallClockEpoch("2026-03-29"), 1774742400);

// 5) day diff: a new connection from a host that already had another one must be shown
const day = (edges, nodes) => ({ nodes: nodes.map((id) => ({ data: { id } })),
  edges: edges.map(([src, dst]) => ({ data: { source: src, target: dst, label: "Event", eid: 4624 } })) });
const d1 = day([["n7", "n1000"]], ["n7", "n1000"]);
const d2 = day([["n7", "n1000"], ["n7", "n2000"]], ["n7", "n1000", "n2000"]);
const diff = sandbox.getArrayDiff(d1, d2);
assert.deepStrictEqual(diff.map((e) => e.data.target), ["n2000"]);
const diffNodes = sandbox.nodeConcat(d1, { edges: diff, nodes: d2.nodes });
assert.deepStrictEqual(diffNodes.map((n) => n.data.id).sort(), ["n2000", "n7"]);

// 6) OPTIONAL MATCH rows: a user without relationships is drawn alone
g = { nodes: [], edges: [] };
g = sandbox.buildGraph(g, [user(3000, "backdoor"), null, null], "noRoot");
assert.strictEqual(g.nodes.length, 1);
assert.strictEqual(g.edges.length, 0);

// 7) host search looks at both properties (name in IP, addresses in hostname, or the reverse)
const cond = sandbox.searchCondition("IPAddress", "192.0.2.5");
assert.ok(cond.includes('ip.IP CONTAINS "192.0.2.5"') && cond.includes('ip.hostname CONTAINS "192.0.2.5"'));
assert.strictEqual(sandbox.searchCondition("Hostname", "ws01"), sandbox.searchCondition("IPAddress", "ws01"));

// 8) CSV cells: quoted, formula prefix neutralised
assert.strictEqual(sandbox.csvCell("=cmd|' /C calc'!A0"), '"\'=cmd|\' /C calc\'!A0"');
assert.strictEqual(sandbox.csvCell('a"b'), '"a""b"');
assert.strictEqual(sandbox.csvCell(null), '""');

console.log("buildGraph tests passed");
