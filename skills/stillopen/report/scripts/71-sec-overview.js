/* Security Overview: problems by severity, signs of use, coverage, the log hunt, areas and the most severe
   findings. Every panel opens Findings (or the page behind it) filtered to what was clicked. */
(function () {
  "use strict";
  var SO = window.SO, R = SO.R, V = SO.V, vx = SO.vx;
  var KINDS = [["code", "Code"], ["config", "Provider settings"], ["reasoning", "Reasoning"], ["probe", "Live test"]];
  SO.LEVELS = ["critical", "high", "medium", "low", "informational"];
  var TICKS = 60;
  var byId = {};
  R.findings.forEach(function (f) { byId[f.id] = f; });

  function panel(id, title, span, action) {
    var box = SO.el("section", "vx-panel vx-box " + span);
    box.id = id;
    box.setAttribute("aria-labelledby", id + "-title");
    var head = SO.el("div", "vx-box-head");
    var heading = SO.el("h2", "vx-label", title);
    heading.id = id + "-title";
    SO.add(head, heading, action || null);
    box.appendChild(head);
    return box;
  }
  function more(text, href) { return vx.link(text + " \u2192", href); }

  /* A finding as a dense row that opens it in Findings. */
  SO.findingRow = function (f, end) {
    var row = SO.el("a", "vx-row");
    row.href = SO.findingHref(f.id);
    SO.add(row, SO.sevTag(f.severity), SO.el("span", "vx-mono vx-dim", f.check_id),
            SO.el("span", "vx-row-text", f.title), end || null);
    return row;
  };
  function hits(f) {
    var link = f.hunt && f.hunt.status === "signs" ? f.hunt : null;
    return link ? SO.el("span", "vx-hot vx-mono", SO.plural(link.hits, "hit")) : null;
  }

  function problems() {
    var box = panel("ov-problems", "Problems", "vx-span-5", more("All findings", "#security/findings"));
    var rows = V.counts.severity.filter(function (row) { return row.count; });
    SO.add(box, SO.el("span", "vx-big", V.counts.findings),
            vx.stack(rows.map(function (row) { return {count: row.count, cls: "sev-" + row.severity}; }), TICKS));
    var legend = SO.el("div", "vx-legend");
    rows.forEach(function (row) {
      var link = SO.el("a");
      link.href = "#security/findings?sev=" + row.severity;
      SO.add(link, SO.el("i", "sev-" + row.severity), SO.el("span", null, SO.SEV_NAME[row.severity]),
              SO.el("span", "vx-n", row.count));
      legend.appendChild(link);
    });
    box.appendChild(legend);
    var sure = SO.el("div", "vx-sub");
    var confidence = SO.el("div", "vx-legend");
    V.security.confidence.forEach(function (row) {
      var link = SO.el("a");
      link.href = "#security/findings?conf=" + row.confidence;
      SO.add(link, SO.el("span", null, row.label), SO.el("span", "vx-n", row.count));
      confidence.appendChild(link);
    });
    SO.add(sure, SO.el("p", "vx-label", "Confidence"), confidence);
    box.appendChild(sure);
    box.appendChild(vx.srTable("Findings by severity", ["Severity", "Findings"], rows.map(function (row) {
      return [SO.SEV_NAME[row.severity], String(row.count)];
    })));
    return box;
  }

  function signs() {
    var box = panel("ov-signs", "Signs of use", "vx-span-7", V.hunt.hunted ? more("Log hunt", "#security/logs") : null);
    if (!V.hunt.hunted) {
      box.appendChild(SO.el("p", "vx-note", V.hunt.note));
      return box;
    }
    if (!V.signs.length) {
      box.appendChild(SO.el("p", "vx-note", "No finding's rule matched in these logs."));
      return box;
    }
    var list = SO.el("div", "vx-rows");
    V.signs.forEach(function (sign) {
      var end = SO.el("span", "vx-row-end");
      SO.add(end, SO.el("span", "vx-hot vx-mono", SO.plural(sign.hits, "hit")),
              SO.el("span", "vx-dim vx-mono", vx.when(sign.first)));
      list.appendChild(SO.findingRow(byId[sign.id], end));
    });
    box.appendChild(list);
    return box;
  }

  function coverage() {
    var box = panel("ov-coverage", "Coverage", "vx-span-4", more("Checks", "#security/checks"));
    var list = SO.el("div", "vx-rows");
    KINDS.forEach(function (kind) {
      var row = SO.el("a", "vx-row");
      row.href = "#security/findings?found=" + kind[0];
      SO.add(row, SO.el("span", "vx-row-text", kind[1]),
              SO.el("span", "vx-mono vx-dim", SO.plural(V.counts.checks_by[kind[0]], "check")),
              SO.el("span", "vx-mono", SO.plural(V.counts.found_by[kind[0]], "finding")));
      list.appendChild(row);
    });
    /* Confirmed live is the scan's own answer; seen live is something the scan saw, kept apart. */
    [["1", "Confirmed live", function (f) { return !!f.confirmed_live; }],
     ["seen", "Seen live", function (f) { return !!f.observed_live && !f.confirmed_live; }]].forEach(function (kind) {
      var live = SO.el("a", "vx-row");
      live.href = "#security/findings?live=" + kind[0];
      live.setAttribute("data-live", kind[0]);
      SO.add(live, SO.el("span", "vx-row-text", kind[1]), SO.el("span"),
              SO.el("span", "vx-mono", SO.plural(R.findings.filter(kind[2]).length, "finding")));
      list.appendChild(live);
    });
    var blocked = SO.el("a", "vx-row");
    blocked.href = "#security/checks?outcome=could_not_check";
    SO.add(blocked, SO.el("span", "vx-row-text", "Could not check"),
            SO.el("span", "vx-mono", SO.plural(V.counts.outcomes.could_not_check, "check")));
    list.appendChild(blocked);
    box.appendChild(list);
    return box;
  }

  function levelClass(level) { return "lvl-" + level; }

  function logs() {
    var box = panel("ov-logs", "Log hunt", "vx-span-8", V.hunt.hunted ? more("Open", "#security/logs") : null);
    if (!V.hunt.hunted) {
      box.appendChild(SO.el("p", "vx-note", V.hunt.note));
      return box;
    }
    var stats = SO.el("div", "vx-stats");
    SO.add(stats, SO.el("span", "vx-mono", SO.plural(V.hunt.hits, "hit")),
            SO.el("span", "vx-mono vx-dim", SO.plural(V.hunt.events, "event")),
            SO.el("span", "vx-mono vx-dim", SO.plural(V.hunt.rules_ran, "rule") + " ran"));
    box.appendChild(stats);
    if (!V.logs.buckets.length) {
      box.appendChild(SO.el("p", "vx-note", V.hunt.note));
      return box;
    }
    box.appendChild(vx.columns(V.logs.buckets, SO.LEVELS, levelClass));
    var axis = SO.el("div", "vx-axis");
    SO.add(axis, SO.el("span", null, vx.when(V.logs.start)), SO.el("span", null, vx.when(V.logs.end)));
    box.appendChild(axis);
    var legend = SO.el("div", "vx-legend vx-legend-static");
    [["critical", "Critical, high"], ["medium", "Medium"], ["low", "Low"], ["informational", "Informational"]]
      .forEach(function (pair) {
        legend.appendChild(SO.add(SO.el("span"), SO.el("i", levelClass(pair[0])), SO.el("span", null, pair[1])));
      });
    box.appendChild(legend);
    box.appendChild(vx.srTable("Matching log events over time", ["From", "Events"], V.logs.buckets.map(function (bucket) {
      return [vx.when(bucket.start), String(bucket.total)];
    })));
    return box;
  }

  function areas() {
    var box = panel("ov-areas", "By area", "vx-span-5", null);
    var rows = V.counts.areas.map(function (row) {
      return {label: row.name, count: row.count, href: "#security/findings?area=" + row.area};
    });
    box.appendChild(vx.hbars(rows));
    box.appendChild(vx.srTable("Findings by area", ["Area", "Findings"], V.counts.areas.map(function (row) {
      return [row.name, String(row.count)];
    })));
    return box;
  }

  function top() {
    var box = panel("ov-top", "Most severe", "vx-span-7", more("All findings", "#security/findings"));
    var list = SO.el("div", "vx-rows");
    V.security.top.forEach(function (id) { list.appendChild(SO.findingRow(byId[id], hits(byId[id]))); });
    box.appendChild(list);
    return box;
  }

  SO.register(function overview() {
    var page = document.getElementById("view-overview");
    var head = SO.el("div", "vx-page-head");
    var title = SO.el("h1", "vx-page-title", V.security.headline);
    title.id = "overview-headline";
    SO.add(head, SO.el("p", "vx-label", "Overview"), title, SO.el("p", "vx-lede", V.security.sub),
            V.security.left_out ? SO.el("p", "vx-note vx-left-out", V.security.left_out) : null);
    var grid = SO.el("div", "vx-grid");
    SO.add(grid, problems(), signs(), coverage(), logs(), areas(), top());
    SO.add(page, head, grid);
  });

  SO.selftests.push({name: "overview: the panels match the view model", run: function () {
    var legend = document.querySelectorAll("#ov-problems > .vx-legend a");
    var rows = V.counts.severity.filter(function (row) { return row.count; });
    if (legend.length !== rows.length) return false;
    for (var i = 0; i < rows.length; i++) {
      if (legend[i].querySelector(".vx-n").textContent !== String(rows[i].count)) return false;
    }
    return document.querySelector("#ov-problems .vx-big").textContent === String(V.counts.findings) &&
      document.querySelectorAll("#ov-problems .vx-stack i").length === TICKS &&
      document.querySelectorAll("#ov-signs a.vx-row").length === (V.hunt.hunted ? V.signs.length : 0) &&
      document.querySelectorAll("#ov-top a.vx-row").length === V.security.top.length &&
      document.querySelectorAll("#ov-areas a.vx-hbar").length === V.counts.areas.length;
  }});
})();
