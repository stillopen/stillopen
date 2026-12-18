// Parse and type-check every query in siem/sentinel/stillopen.kql with Kusto.Language, Microsoft's KQL parser (its
// JavaScript build, @kusto/language-service-next), against the table siem/sentinel/columns.json describes, with
// Sentinel's _GetWatchlist declared. It reads files and prints; nothing else. Exit 1 when any query has an error.
//   cd tools/kql_check && npm ci --ignore-scripts && node check.js
"use strict";
const fs = require("fs");
const path = require("path");

const ROOT = path.join(__dirname, "..", "..");
const pkg = path.join(__dirname, "node_modules", "@kusto", "language-service-next");
global.Bridge = require(path.join(pkg, "bridge.js"));
require(path.join(pkg, "Kusto.Language.Bridge.js"));
const K = global.Kusto.Language;

const columns = JSON.parse(fs.readFileSync(path.join(ROOT, "siem", "sentinel", "columns.json"), "utf8"));
const schema = "(" + Object.entries(columns).map(([name, kind]) => "['" + name + "']:" + kind).join(", ") + ")";
const table = new K.Symbols.TableSymbol.$ctor7("StillopenEvents", schema, null);
const watchlist = new K.Symbols.FunctionSymbol.$ctor16("_GetWatchlist", "(watchlistAlias:string)",
  "{ datatable(SearchKey:string)[] }", null);
const globals = K.GlobalState.Default.WithDatabase(new K.Symbols.DatabaseSymbol.$ctor1("sentinel", [table, watchlist], false));

const text = fs.readFileSync(path.join(ROOT, "siem", "sentinel", "stillopen.kql"), "utf8").replace(/\r\n/g, "\n");
const blocks = text.split(/\n\n/).map((block) => {
  const lines = block.split("\n");
  const title = (lines.find((line) => /^\/\/ [A-Z]+-\d+: /.test(line)) || "").slice(3);
  return {title: title, query: lines.filter((line) => !line.startsWith("//")).join("\n").trim()};
}).filter((block) => block.query);

let bad = 0;
for (const block of blocks) {
  const diagnostics = K.KustoCode.ParseAndAnalyze(block.query, globals).GetDiagnostics();
  const errors = [];
  for (let i = 0; i < diagnostics.Count; i++) {
    const item = diagnostics.getItem(i);
    if (item.Severity === "Error") errors.push(item.Message + " (at " + item.Start + ")");
  }
  if (errors.length) {
    bad++;
    console.log(block.title + "\n  " + errors.join("\n  "));
  }
}
console.log(blocks.length + " queries parsed and type-checked against " + Object.keys(columns).length +
            " columns: " + bad + " with errors.");
process.exit(bad || !blocks.length ? 1 : 0);
