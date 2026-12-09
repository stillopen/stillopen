/* Security Checks: every check with its outcome, area, how it looks and what it found or why it could not run;
   a tick bar sums the outcomes; filtered by #security/checks?outcome=. Then the live scan's leads (routes where
   free and paid accounts got the same values), how this report was made, and the scan's activity for print. */
(function () {
  "use strict";
  var SO = window.SO, R = SO.R, V = SO.V, vx = SO.vx;
  var OUTCOMES = ["failed", "could_not_check", "passed", "not_applicable"];
  var raw = {}, rows = [], chips = [];
  R.coverage.checks.forEach(function (check) { raw[check.id] = check; });

  function apply(outcome) {
    chips.forEach(function (chip) { chip.setAttribute("aria-pressed", String(chip.getAttribute("data-outcome") === outcome)); });
    rows.forEach(function (row) { row.node.hidden = !!outcome && row.outcome !== outcome; });
  }
  SO.secRoutes.checks = function (arg, params) { apply(OUTCOMES.indexOf(params.outcome) >= 0 ? params.outcome : ""); };

  function summary() {
    var box = SO.el("section", "vx-panel vx-box vx-block");
    box.setAttribute("aria-label", "Outcomes");
    var counts = V.counts.outcomes;
    var present = V.checked.counts.filter(function (row) { return counts[row.outcome]; });
    box.appendChild(vx.stack(present.map(function (row) { return {count: counts[row.outcome], cls: "out-" + row.outcome}; }), 60));
    var legend = SO.el("div", "vx-legend");
    present.forEach(function (row) {
      var link = SO.el("a");
      link.href = "#security/checks?outcome=" + row.outcome;
      SO.add(link, SO.el("i", "out-" + row.outcome), SO.el("span", null, row.label), SO.el("span", "vx-n", counts[row.outcome]));
      legend.appendChild(link);
    });
    box.appendChild(legend);
    box.appendChild(vx.srTable("Checks by outcome", ["Outcome", "Checks"], present.map(function (row) {
      return [row.label, String(counts[row.outcome])];
    })));
    return box;
  }

  function filters() {
    var seg = SO.el("div", "vx-seg vx-seg-sev");
    seg.setAttribute("role", "group");
    seg.setAttribute("aria-label", "Show checks by outcome");
    [["", "All", V.counts.checks]].concat(OUTCOMES.map(function (outcome) {
      return [outcome, V.checked.tags[outcome], V.counts.outcomes[outcome]];
    })).forEach(function (item) {
      var chip = SO.el("button");
      chip.type = "button";
      chip.setAttribute("data-outcome", item[0]);
      SO.add(chip, SO.el("span", null, item[1]), SO.el("span", "vx-n", item[2]));
      chip.addEventListener("click", function () {
        if (history.replaceState) history.replaceState(null, "", "#security/checks" + (item[0] ? "?outcome=" + item[0] : ""));
        apply(item[0]);
      });
      chips.push(chip);
      seg.appendChild(chip);
    });
    var bar = SO.el("div", "vx-filters");
    bar.appendChild(seg);
    return bar;
  }

  function table() {
    var box = SO.el("table", "vx-table vx-checks-table");
    box.setAttribute("aria-label", "Every check");
    var top = SO.el("tr");
    ["Outcome", "Check", "Title", "Area", "Looks at", "Worst", "Result"].forEach(function (name) {
      top.appendChild(SO.el("th", null, name));
    });
    box.appendChild(SO.add(SO.el("thead"), top));
    var body = SO.el("tbody");
    V.coverage.forEach(function (area) {
      area.checks.forEach(function (row) {
        var check = raw[row.id] || {kinds: [], title: row.id};
        var tr = SO.el("tr", "vx-check-row");
        tr.setAttribute("data-check", row.id);
        tr.setAttribute("data-outcome", row.outcome);
        var result = SO.el("td", "vx-check-result");
        result.appendChild(SO.el("span", null, row.text));
        if (row.outcome === "failed") {
          var links = SO.el("span", "vx-links");
          R.findings.forEach(function (f) {
            if (f.check_id !== row.id) return;
            /* Several findings of one check share a title, so each link says where its finding is. */
            var link = SO.el("a", "vx-mono", V.plain.cards[f.id] ? V.plain.cards[f.id].place : f.title);
            link.href = SO.findingHref(f.id);
            links.appendChild(link);
          });
          result.appendChild(links);
        }
        var worst = SO.el("td");
        if (row.outcome === "failed" && check.worst) worst.appendChild(SO.sevTag(check.worst));
        SO.add(tr, SO.add(SO.el("td"), SO.el("span", "vx-tag vx-tag-" + row.outcome, V.checked.tags[row.outcome])),
                SO.el("td", "vx-mono", row.id), SO.el("td", null, check.title), SO.el("td", null, area.name),
                SO.el("td", "vx-mono vx-dim", (check.kinds || []).map(function (kind) { return SO.FOUND_BY[kind] || kind; }).join(", ")),
                worst, result);
        rows.push({node: tr, outcome: row.outcome});
        body.appendChild(tr);
      });
    });
    box.appendChild(body);
    var wrap = SO.el("section", "vx-panel vx-box vx-block");
    wrap.setAttribute("aria-label", "Every check");
    wrap.appendChild(box);
    return wrap;
  }

  function leads() {
    if (!V.leads.rows.length) return null;
    var box = SO.el("section", "vx-panel vx-box vx-block");
    box.id = "ck-leads";
    SO.add(box, SO.el("h2", "vx-label", V.leads.headline), SO.el("p", "vx-note", V.leads.lede));
    var table = SO.el("table", "vx-table vx-leads-table");
    table.setAttribute("aria-label", V.leads.headline);
    var top = SO.el("tr");
    ["Route", "Code", "Same for both", "Only the paid account got", "Finding"].forEach(function (name) {
      top.appendChild(SO.el("th", null, name));
    });
    table.appendChild(SO.add(SO.el("thead"), top));
    var body = SO.el("tbody");
    V.leads.rows.forEach(function (row) {
      var tr = SO.el("tr", "vx-lead-row");
      tr.setAttribute("data-path", row.path);
      var found = SO.el("td");
      if (row.finding) {
        var link = SO.el("a", null, "Confirmed");
        link.href = SO.findingHref(row.finding);
        found.appendChild(link);
      } else {
        found.appendChild(SO.el("span", "vx-dim", "For a person to judge"));
      }
      SO.add(tr, SO.el("td", "vx-mono", "GET " + row.path), SO.el("td", "vx-mono vx-dim", row.place),
              SO.el("td", "vx-mono", row.same), SO.el("td", "vx-mono vx-dim", row.paid_only || "nothing"), found);
      body.appendChild(tr);
    });
    table.appendChild(body);
    box.appendChild(table);
    return box;
  }

  function method() {
    var box = SO.el("section", "vx-panel vx-box vx-block");
    box.id = "ck-method";
    box.appendChild(SO.el("h2", "vx-label", "How this report was made"));
    var providers = R.run.providers_read.map(function (p) {
      return p.name.charAt(0).toUpperCase() + p.name.slice(1) + " settings " + (SO.READ_FROM[p.source] || p.source);
    });
    var H = R.hunt;
    var facts = SO.el("dl", "vx-facts");
    function fact(term, value) { SO.add(facts, SO.el("dt", "vx-label", term), SO.el("dd", null, value)); }
    fact("Files read", SO.plural(R.run.files_scanned, "file") + (R.run.languages.length ? " in " + R.run.languages.join(", ") : ""));
    fact("Code and settings checks", "Run as scripts. The same project always gives the same findings.");
    fact("Provider settings", providers.length ? providers.join(", ") + "." : "None were read.");
    fact("Reasoning checks", R.run.reasoning ? "Traced by the model. Every cited line was matched against the source " +
         "before it was accepted." : "Not run.");
    fact("Live tests", R.run.probes.length ? "Read-only requests (GET, HEAD and OPTIONS), within a request budget, " +
         "to hosts the owner named: " +
         R.run.probe_targets.join(", ") + "." : "None were run.");
    fact("Log hunt", H ? "Sigma rules run over " + V.hunt.events.toLocaleString() + " log events from " +
         SO.plural(V.hunt.sources.filter(function (s) { return s.events; }).length, "source") + ", on this machine. " +
         (H.pseudonyms ? "Emails and names in this report are replaced with person-1, person-2." :
          "Emails and names are shown as logged.") : "Not run.");
    box.appendChild(facts);
    var limits = SO.el("ul", "vx-list vx-gap");
    ["Code checks read JavaScript, TypeScript, Python and SQL migrations. Other languages are not analysed.",
     "Reasoning findings depend on the model that wrote them. Treat them as leads for a person to confirm.",
     "Provider settings are as they were when each snapshot was taken.",
     "A passed check means its specific test found nothing. It does not prove that area is secure.",
     "The log hunt sees only the logs your providers still keep. A hit is a lead to look into, not proof of an attack.",
     "Secrets are shown only as a prefix and their last four characters, here and in findings.json."
    ].forEach(function (text) { limits.appendChild(SO.el("li", null, text)); });
    SO.add(box, SO.el("p", "vx-label vx-gap", "What this tool cannot find"), limits);
    return box;
  }

  function activity() {
    var box = SO.el("section", "vx-block print-only");
    box.id = "ck-activity";
    box.appendChild(SO.el("h2", "vx-label", "Scan activity"));
    var list = SO.el("table", "vx-table");
    list.setAttribute("aria-label", "Scan activity");
    (R.run.activity || []).forEach(function (event) {
      list.appendChild(SO.add(SO.el("tr", "vx-activity"), SO.el("td", "vx-mono", SO.clock(event.at)),
                               SO.el("td", null, event.source), SO.el("td", null, event.text)));
    });
    box.appendChild(list);
    return box;
  }

  SO.register(function checksPage() {
    var page = document.getElementById("view-checks");
    var head = SO.el("div", "vx-page-head vx-page-head-tight");
    SO.add(head, SO.el("h1", "vx-page-title", "Checks"), SO.el("p", "vx-label", SO.plural(V.counts.checks, "check")));
    SO.add(page, head, summary(), filters(), table(), leads(), method(), activity());
    if (SO.hooks.glossify) SO.hooks.glossify(document.getElementById("ck-method"));
    apply("");
  });

  SO.selftests.push({name: "checks: one row per lead of the live scan", run: function () {
    return document.querySelectorAll("#view-checks .vx-lead-row").length === V.leads.rows.length &&
      !document.getElementById("ck-leads") === !V.leads.rows.length;
  }});

  SO.selftests.push({name: "checks: the leads table fits its panel", run: function () {
    var box = document.getElementById("ck-leads");
    if (!box) return true;
    var before = SO.shell.current;
    SO.showView("checks");
    var table = box.querySelector(".vx-leads-table");
    var fits = table.getBoundingClientRect().width > 0 &&
      table.getBoundingClientRect().right <= box.getBoundingClientRect().right + 1;
    SO.showView(before && before.path === "security" ? before.page : null);
    return fits;
  }});

  SO.selftests.push({name: "checks: one row per check, and the outcome filter", run: function () {
    var all = document.querySelectorAll("#view-checks .vx-check-row").length === V.counts.checks;
    apply("could_not_check");
    var some = document.querySelectorAll("#view-checks .vx-check-row:not([hidden])").length === V.counts.outcomes.could_not_check;
    apply("");
    return all && some;
  }});
})();
