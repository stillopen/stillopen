/* Security Log hunt: what was searched, the hits over time, the rules that matched, one rule's events when opened
   (#security/logs/<rule>), and what could not be searched, so a quiet hunt is never taken for a clean one.
   A hit is a sign to look into, not proof of an attack. */
(function () {
  "use strict";
  var SO = window.SO, R = SO.R, V = SO.V, vx = SO.vx, H = R.hunt || null;
  var WHO = ["client_ip", "c-ip", "email", "actor_username", "customer"];
  /* No prototype: a link to #security/logs/constructor names no rule. */
  var labels = Object.create(null), rules = Object.create(null), page, opened;
  ((H && H.sources) || []).forEach(function (source) { labels[source.source] = source.label; });
  ((H && H.rules) || []).forEach(function (rule) { rules[rule.id] = rule; });
  var byId = Object.create(null);
  R.findings.forEach(function (f) { byId[f.id] = f; });

  SO.levelTag = function (level) {
    var key = {critical: "critical", high: "high", medium: "medium", low: "low"}[level] || "info";
    return SO.el("span", "vx-sev vx-sev-" + key, level || "informational");
  };
  SO.hitsOfRule = function (id) { return H ? H.hits.filter(function (hit) { return hit.rule === id; }) : []; };

  function who(hit) {
    var keys = Object.keys(hit.group || {});
    if (keys.length) return keys.map(function (key) { return hit.group[key]; }).join(", ");
    var fields = hit.events.length ? hit.events[0].fields : {};
    for (var i = 0; i < WHO.length; i++) {
      var value = fields[WHO[i]];
      if (value !== undefined && value !== null && typeof value !== "object") return String(value);
    }
    return "";
  }

  function table(head, rows, cls, label) {
    var box = SO.el("table", "vx-table " + (cls || ""));
    box.setAttribute("aria-label", label);
    var top = SO.el("tr");
    head.forEach(function (name) { top.appendChild(SO.el("th", null, name)); });
    box.appendChild(SO.add(SO.el("thead"), top));
    var body = SO.el("tbody");
    rows.forEach(function (row) { body.appendChild(row); });
    box.appendChild(body);
    return box;
  }
  function cell(content, cls) {
    var td = SO.el("td", cls || null);
    if (content !== null && content !== undefined) SO.add(td, typeof content === "object" ? content : String(content));
    return td;
  }
  function stat(label, value) {
    var box = SO.el("div", "vx-stat");
    SO.add(box, SO.el("span", "vx-label", label), SO.el("span", "vx-stat-n", value));
    return box;
  }
  function box(id, title) {
    var node = SO.el("section", "vx-panel vx-box vx-block");
    node.id = id;
    node.appendChild(SO.el("h2", "vx-label", title));
    return node;
  }
  function findingLinks(ids) {
    var span = SO.el("span", "vx-links");
    ids.forEach(function (id) {
      var link = SO.el("a", null, byId[id] ? byId[id].title : id);
      link.href = SO.findingHref(id);
      span.appendChild(link);
    });
    return span;
  }

  function strip() {
    var node = SO.el("div", "vx-strip vx-panel");
    node.id = "lh-strip";
    var read = V.hunt.sources.filter(function (source) { return source.events; }).length;
    var when = SO.el("span", "vx-stat-n vx-stat-when", V.hunt.start ? vx.when(V.hunt.start) + " to " + vx.when(V.hunt.end) : "");
    var windowCell = SO.el("div", "vx-stat vx-stat-wide");
    SO.add(windowCell, SO.el("span", "vx-label", "Window"), when);
    SO.add(node, stat("Hits", V.hunt.hits), stat("Events", V.hunt.events), stat("Sources", read), windowCell,
            stat("Rules ran", V.hunt.rules_ran), stat("Not run", V.hunt.rules_not_run));
    return node;
  }

  function timeline() {
    var node = box("lh-timeline", "Matching events over time");
    if (!V.logs.buckets.length) {
      node.appendChild(SO.el("p", "vx-note", V.hunt.note));
      return node;
    }
    node.appendChild(vx.columns(V.logs.buckets, SO.LEVELS, function (level) { return "lvl-" + level; }));
    var axis = SO.el("div", "vx-axis");
    SO.add(axis, SO.el("span", null, vx.when(V.logs.start)), SO.el("span", null, vx.when(V.logs.end)));
    node.appendChild(axis);
    if (V.logs.not_drawn) {
      node.appendChild(SO.el("p", "vx-note vx-gap", "The events of " + SO.plural(V.logs.not_drawn, "hit") +
        " past the first 50 of a rule are not drawn here. They are in timeline.csv."));
    }
    node.appendChild(vx.srTable("Matching log events over time", ["From", "Events"], V.logs.buckets.map(function (bucket) {
      return [vx.when(bucket.start), String(bucket.total)];
    })));
    return node;
  }

  function ruleTable() {
    var node = box("lh-rules", "Rules that matched");
    var matched = V.rules.filter(function (row) { return row.hits; });
    if (!matched.length) {
      node.appendChild(SO.el("p", "vx-note", V.hunt.note));
      return node;
    }
    node.appendChild(table(["Level", "Rule", "Title", "Hits", "First", "Last", "Finding"], matched.map(function (row) {
      var tr = SO.el("tr");
      tr.setAttribute("data-rule", row.id);
      var link = SO.el("a", "vx-mono", row.id);
      link.href = "#security/logs/" + encodeURIComponent(row.id);
      SO.add(tr, cell(SO.levelTag(row.level)), cell(link), cell(row.title), cell(row.hits, "vx-mono vx-hot"),
              cell(vx.when(row.first), "vx-mono vx-dim"), cell(vx.when(row.last), "vx-mono vx-dim"),
              cell(findingLinks(row.findings)));
      return tr;
    }), "vx-rules-table", "Rules that matched"));
    return node;
  }

  function ruleEvents(id) {
    var rule = rules[id];
    var node = box("lh-rule", "Rule " + id);
    var hits = SO.hitsOfRule(id);
    var head = SO.el("div", "vx-rule-head");
    SO.add(head, SO.levelTag(rule.level), SO.el("strong", null, rule.title),
            SO.el("span", "vx-mono vx-dim", rule.sources.map(function (s) { return labels[s] || s; }).join(", ")));
    node.appendChild(head);
    node.appendChild(SO.el("p", "vx-dtext", rule.plain ? rule.plain.meaning : rule.description || rule.title));
    var row = null;
    V.rules.forEach(function (item) { if (item.id === id) row = item; });
    if (row && row.findings.length) {
      SO.add(node, SO.el("p", "vx-label vx-gap", "This is a sign of"), findingLinks(row.findings));
    }
    if (rule.plain && rule.plain.next) SO.add(node, SO.el("p", "vx-label vx-gap", "What to do next"),
                                               SO.el("p", "vx-dtext", rule.plain.next));
    if (rule.falsepositives && rule.falsepositives.length) {
      var fps = SO.el("ul", "vx-list");
      rule.falsepositives.forEach(function (text) { fps.appendChild(SO.el("li", null, text)); });
      SO.add(node, SO.el("p", "vx-label vx-gap", "It could also be"), fps);
    }
    node.appendChild(table(["When", "Who", "Source", "What happened", "Evidence"], hits.map(function (hit) {
      var tr = SO.el("tr", "vx-hit");
      var evidence = hit.events.length ? hit.events[0].ref : "";
      if (hit.count > 1) evidence += " and " + SO.plural(hit.count - 1, "more event");
      SO.add(tr, cell(vx.when(hit.time), "vx-mono"), cell(who(hit), "vx-mono"), cell(labels[hit.source] || hit.source),
              cell(hit.summary), cell(evidence, "vx-mono vx-dim"));
      return tr;
    }), "", "Events of rule " + id));
    var more = (H.truncated || {})[id] || 0;
    if (more) node.appendChild(SO.el("p", "vx-note vx-gap", "And " + SO.plural(more, "more hit") + " in timeline.csv."));
    if (rule.blind_fields && rule.blind_fields.length) {
      node.appendChild(SO.el("p", "vx-note vx-gap", "These logs never had " + rule.blind_fields.join(", ") +
                              ", so part of this rule could not match."));
    }
    var actions = SO.el("div", "vx-actions");
    SO.add(actions, vx.link("Open in Explorer \u2192", "#security/explorer?rule=" + encodeURIComponent(id)),
            vx.link("The rule \u2192", "#security/rules/" + encodeURIComponent(id)));
    node.appendChild(actions);
    return node;
  }

  function gaps() {
    var node = box("lh-gaps", "What could not be searched");
    var rows = [];
    V.hunt.not_run.forEach(function (row) {
      rows.push(SO.add(SO.el("tr"), cell(SO.el("span", "vx-mono", row.id)), cell("Did not run"), cell(row.title),
                        cell(row.reason, "vx-dim")));
    });
    V.hunt.blind.forEach(function (row) {
      rows.push(SO.add(SO.el("tr"), cell(SO.el("span", "vx-mono", row.id)), cell("Fields missing"), cell(row.title),
                        cell(row.fields.join(", "), "vx-mono vx-dim")));
    });
    V.hunt.files_not_read.forEach(function (row) {
      rows.push(SO.add(SO.el("tr"), cell(SO.el("span", "vx-mono", row.path)), cell("Not read"), cell(""),
                        cell(row.reason, "vx-dim")));
    });
    if (rows.length) node.appendChild(table(["Item", "State", "What", "Why"], rows, "", "What could not be searched"));
    else node.appendChild(SO.el("p", "vx-note", "Every rule ran and every file was read."));
    V.hunt.warnings.forEach(function (text) { node.appendChild(SO.el("p", "vx-note vx-gap", text)); });
    return node;
  }

  /* Where to look first: the hunt's results summary, as Hayabusa gives one. Every block is a table, so the numbers
     read aloud as they show. */
  function part(title, content) {
    var node = SO.el("div", "vx-first-part");
    SO.add(node, SO.el("h3", "vx-label", title), content);
    return node;
  }
  function lookFirst() {
    var d = V.hunt.detail;
    var node = box("lh-first", "Where to look first");
    var r = d.reduction;
    node.appendChild(SO.el("p", "vx-note", r.events_with_hits + " of " + r.events + " events (" + r.percent +
                                          "%) are behind a hit."));
    var grid = SO.el("div", "vx-first");
    grid.appendChild(part("By level", table(["Level", "Hits", "Rules"], d.levels.map(function (e) {
      return SO.add(SO.el("tr"), cell(SO.levelTag(e.level)), cell(e.hits, "vx-mono"), cell(e.rules, "vx-mono"));
    }), "vx-first-table", "Hits and rules by level")));
    grid.appendChild(part("Busiest days", table(["Level", "Day (UTC)", "Hits"], d.busiest.map(function (e) {
      return SO.add(SO.el("tr"), cell(SO.levelTag(e.level)), cell(e.day, "vx-mono"), cell(e.hits, "vx-mono"));
    }), "vx-first-table", "The busiest day of each level")));
    var most = d.tactics.reduce(function (top, t) { return Math.max(top, t.hits); }, 0);
    grid.appendChild(part("Tactics", table(["Tactic", "Hits", "Rules"], d.tactics.map(function (t) {
      var track = SO.el("span", "vx-hbar-track");
      var fill = SO.el("i");
      fill.style.width = (most ? 100 * t.hits / most : 0) + "%";
      track.appendChild(fill);
      return SO.add(SO.el("tr"), cell(SO.add(SO.el("div", "vx-first-tactic"), SO.el("span", null, t.name), track)),
                     cell(t.hits, "vx-mono"), cell(t.rules, "vx-mono"));
    }), "vx-first-table", "Hits by ATT&CK tactic")));
    if (d.entities.length) {
      var seen = SO.el("div", "vx-first-seen");
      d.entities.forEach(function (group) {
        var kind = SO.el("div");
        kind.appendChild(SO.el("h4", "vx-label vx-dim", group.label));
        kind.appendChild(table(["Value", "Hits", "Highest"], group.items.map(function (item) {
          var value = cell(item.value, "vx-mono vx-first-value");
          value.title = SO.shown(item.value);
          return SO.add(SO.el("tr"), value, cell(item.hits, "vx-mono"), cell(SO.levelTag(item.level)));
        }), "vx-first-table", "The " + group.label.toLowerCase() + " in the most hits"));
        seen.appendChild(kind);
      });
      var wide = part("Most seen", seen);
      wide.className += " vx-first-wide";
      grid.appendChild(wide);
    }
    node.appendChild(grid);
    return node;
  }

  function sources() {
    var node = box("lh-sources", "Sources");
    /* Unreadable lines and partial collection are shown, so a source that could barely be read is not taken for
       a clean one. */
    node.appendChild(table(["Source", "Events", "Files", "Unreadable lines", "First", "Last", "Note"],
                           V.hunt.sources.map(function (source) {
      return SO.add(SO.el("tr", "vx-src" + (source.events ? "" : " is-empty")), cell(source.label),
                     cell(source.events, "vx-mono"), cell(source.files, "vx-mono"),
                     cell(source.skipped, source.skipped ? "vx-mono" : "vx-mono vx-dim"),
                     cell(vx.when(source.first), "vx-mono vx-dim"), cell(vx.when(source.last), "vx-mono vx-dim"),
                     cell(source.partial ? "Only partly collected: " + source.partial :
                          source.events ? "" : "No events read", "vx-dim"));
    }), "", "Sources"));
    if (V.hunt.pseudonyms) node.appendChild(SO.el("p", "vx-note vx-gap", "Emails and names are shown as person-1, person-2."));
    return node;
  }

  /* Open one rule's events above the table, or close it. */
  function open(id) {
    if (opened) { opened.parentNode.removeChild(opened); opened = null; }
    if (!H || !id || !rules[id]) return;
    opened = ruleEvents(id);
    var table = document.getElementById("lh-rules");
    table.parentNode.insertBefore(opened, table);
    if (SO.hooks.glossify) SO.hooks.glossify(opened);
    opened.scrollIntoView({block: "start"});
  }
  SO.secRoutes.logs = function (arg) { open(arg); };

  SO.register(function logHunt() {
    page = document.getElementById("view-logs");
    var head = SO.el("div", "vx-page-head");
    SO.add(head, SO.el("h1", "vx-page-title", "Log hunt"), SO.el("p", "vx-lede", V.hunt.note));
    page.appendChild(head);
    if (!V.hunt.hunted) return;
    SO.add(page, strip(), timeline());
    if (V.hunt.detail && V.hunt.detail.levels.length) page.appendChild(lookFirst());
    SO.add(page, ruleTable(), gaps(), sources());
  });

  SO.selftests.push({name: "log hunt: where to look first matches the view model", run: function () {
    var d = V.hunt.detail, node = document.getElementById("lh-first");
    if (!d || !d.levels.length) return !node;
    /* Each table's cells, row by row, as the view model says them. */
    var want = [d.levels.map(function (e) { return [e.level, e.hits, e.rules]; }),
                d.busiest.map(function (e) { return [e.level, e.day, e.hits]; }),
                d.tactics.map(function (t) { return [t.name, t.hits, t.rules]; })].concat(
      d.entities.map(function (g) { return g.items.map(function (item) { return [item.value, item.hits, item.level]; }); }));
    var tables = node.querySelectorAll("table");
    if (tables.length !== want.length) return false;
    for (var i = 0; i < want.length; i++) {
      var rows = tables[i].querySelectorAll("tbody tr");
      if (rows.length !== want[i].length) return false;
      for (var r = 0; r < rows.length; r++) {
        var cells = rows[r].querySelectorAll("td");
        for (var c = 0; c < want[i][r].length; c++) {
          if (cells[c].textContent.trim() !== SO.shown(want[i][r][c])) return false;
        }
      }
    }
    return node.querySelectorAll(".vx-hbar-track i").length === d.tactics.length;
  }});

  SO.selftests.push({name: "log hunt: the strip leaves no empty cell", run: function () {
    /* The strip's cells together cover the strip, at any width (a gap would show as a grey block). */
    var strip = document.getElementById("lh-strip");
    if (!strip) return true;
    var before = SO.shell.current;
    SO.showView("logs");
    var box = strip.getBoundingClientRect(), covered = 0;
    Array.prototype.forEach.call(strip.children, function (cell) {
      var rect = cell.getBoundingClientRect();
      covered += rect.width * rect.height;
    });
    SO.showView(before && before.path === "security" ? before.page : null);
    return box.width * box.height > 0 && covered / (box.width * box.height) > 0.95;
  }});

  SO.selftests.push({name: "log hunt: the rule table matches the view model", run: function () {
    var want = V.rules.filter(function (row) { return row.hits; }).length;
    var rows = document.querySelectorAll("#lh-rules tbody tr").length;
    return V.hunt.hunted ? rows === want : !document.getElementById("lh-rules");
  }});
})();
