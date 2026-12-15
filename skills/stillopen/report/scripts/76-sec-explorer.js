/* Security Explorer: every trace step, every scan event and every log hit in one filterable grid, the selected
   row's proof beside it, CSV export and Copy as curl. #security/explorer?rule=<id> shows one rule's hits. */
(function () {
  "use strict";
  var SO = window.SO, R = SO.R, vx;
  var SOURCES = {code: "Code", config: "Config", probe: "Live test", reasoning: "Reasoning", scan: "Scan", logs: "Logs"};
  var notesEvent = {};
  (R.run.activity || []).forEach(function (event) {
    if (event.action === "notes.verify" && event.check_id) notesEvent[event.check_id] = event;
  });
  function problemFor(checkId) {
    var found = SO.problems.filter(function (p) { return p.f.check_id === checkId; })[0];
    return found ? found.n : null;
  }

  function stepSource(f, step) {
    if (step.location && step.location.source === "http") return "probe";
    if (step.location && step.location.source === "config") return "config";
    return {code: "code", config: "config", reasoning: "reasoning", probe: "probe"}[f.kind] || "code";
  }

  function stepTime(f, step) {
    if (step.event && SO.events[step.event]) return SO.events[step.event].at;
    var event = f.kind === "reasoning" ? notesEvent[f.check_id] : SO.checkRun[f.check_id];
    return event ? event.at : R.run.generated_at;
  }

  function eventWhere(event) {
    if (event.url) return "GET " + event.url.replace(/^https?:\/\/[^/]+/, "").split("?")[0];
    return event.check_id || "";
  }

  /* Log hits span days, so their rows show the date as well as the time. */
  function dayClock(iso) {
    var date = new Date(iso);
    if (isNaN(date.getTime())) return iso;
    return date.toLocaleString(undefined, {month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
                                           second: "2-digit", hour12: false});
  }

  SO.explorerRows = function () {
    var rows = [], used = {};
    SO.problems.forEach(function (p) {
      p.f.trace.forEach(function (step) {
        if (step.event) used[step.event] = true;
        rows.push({at: stepTime(p.f, step), source: stepSource(p.f, step), n: p.n, f: p.f, step: step,
                   text: step.text, where: step.location ? SO.locationLabel(step.location) : "",
                   event: step.event ? SO.events[step.event] || null : null});
      });
    });
    (R.run.activity || []).forEach(function (event) {
      if (used[event.id]) return;
      rows.push({at: event.at, source: event.source, n: null, f: null, step: null, text: event.text,
                 where: eventWhere(event), event: event});
    });
    ((R.hunt && R.hunt.hits) || []).forEach(function (hit) {
      var n = hit.check_id ? problemFor(hit.check_id) : null;
      rows.push({at: hit.time, source: "logs", n: n, f: n ? SO.problems[n - 1].f : null, step: null, event: null,
                 hit: hit, text: (hit.standing ? "Standing: " : "") + hit.title + ": " + hit.summary,
                 where: hit.events.length ? hit.events[0].ref : ""});
    });
    rows.forEach(function (row, i) { row.order = i; });
    return rows;
  };

  SO.csvCell = function (value) {
    var text = value === null || value === undefined ? "" : SO.shown(value);
    if (/^[=+\-@\t\r]/.test(text)) text = "'" + text;
    return "\"" + text.replace(/"/g, "\"\"") + "\"";
  };
  SO.toCsv = function (rows) {
    var lines = [["time", "source", "problem", "check", "kind", "event", "where", "detail"].map(SO.csvCell).join(",")];
    rows.forEach(function (row) {
      var detail = row.step ? row.step.searched.join("; ") : row.hit ? row.hit.rule + " " + row.hit.level :
        (row.event && row.event.status) || "";
      var check = row.f ? row.f.check_id : row.hit ? row.hit.check_id || "" : (row.event && row.event.check_id) || "";
      lines.push([row.at, SOURCES[row.source] || row.source, row.n || "", check,
                  row.step ? row.step.kind : row.hit ? "hit" : row.event.action, row.text, row.where, detail]
                 .map(SO.csvCell).join(","));
    });
    return lines.join("\r\n") + "\r\n";
  };
  SO.curl = function (url) { return "curl -i '" + url.replace(/'/g, "'\\''") + "'"; };

  var state = {sources: {}, n: "", group: "none", text: "", rule: "", sort: "time", selected: null};
  var all = [], body, side, ruleChip, draw, findingSelect, sourceChips = {}, countLabel;

  function pair(list, term, value) { SO.add(list, SO.el("dt", "vx-label", term), SO.el("dd", "vx-mono", value)); }

  function hitSide(row) {
    var hit = row.hit, box = SO.el("div", "vx-side-body");
    var tags = SO.el("div", "vx-dtags");
    SO.add(tags, SO.el("span", "vx-tag", "Logs"), SO.levelTag(hit.level),
            hit.standing ? SO.el("span", "vx-tag", "Standing") : null,
            row.n ? SO.el("span", "vx-mono vx-dim", row.f.check_id) : null);
    SO.add(box, tags, SO.el("p", "vx-side-title", hit.summary));
    var facts = SO.el("dl", "vx-facts vx-facts-tight");
    pair(facts, hit.standing ? "Last changed" : "When", SO.localTime(hit.time, true));
    pair(facts, "Rule", hit.rule + ". " + hit.title);
    Object.keys(hit.group).forEach(function (key) { pair(facts, key, hit.group[key]); });
    pair(facts, "Events", String(hit.count) + (hit.first !== hit.last ? ", " + SO.clock(hit.first) + " to " + SO.clock(hit.last) : ""));
    box.appendChild(facts);
    var table = SO.el("table", "vx-table");
    table.setAttribute("aria-label", "Events of this hit");
    hit.events.forEach(function (item) {
      var keys = Object.keys(item.fields).slice(0, 6).map(function (key) {
        var value = item.fields[key];
        return key + "=" + (typeof value === "object" ? JSON.stringify(value) : value);
      });
      table.appendChild(SO.add(SO.el("tr"), SO.el("td", "vx-mono", item.ref), SO.el("td", "vx-mono", keys.join(" "))));
    });
    box.appendChild(table);
    if (hit.more_events) box.appendChild(SO.el("p", "vx-note vx-gap", "And " + SO.plural(hit.more_events, "more event") + " in hunt.json."));
    var actions = SO.el("div", "vx-actions");
    actions.appendChild(vx.link("Open in Log hunt \u2192", "#security/logs/" + encodeURIComponent(hit.rule)));
    if (row.f) actions.appendChild(vx.link("Open the finding \u2192", SO.findingHref(row.f.id)));
    box.appendChild(actions);
    return box;
  }

  function sideFor(row) {
    if (row.hit) return hitSide(row);
    var box = SO.el("div", "vx-side-body vx-detail");
    var tags = SO.el("div", "vx-dtags");
    tags.appendChild(SO.el("span", "vx-tag", SOURCES[row.source] || row.source));
    var kind = row.step ? (SO.STEP_KINDS[row.step.kind] || {label: row.step.kind}).label : null;
    if (row.step && row.step.verdict) kind = row.step.verdict === "safe" ? "Refused, as it should be" : "Accepted";
    if (kind && kind !== SOURCES[row.source]) tags.appendChild(SO.el("span", "vx-tag", kind));
    if (row.f) tags.appendChild(SO.el("span", "vx-mono vx-dim", row.f.check_id));
    SO.add(box, tags, SO.el("p", "vx-side-title", row.text));
    var facts = SO.el("dl", "vx-facts vx-facts-tight");
    pair(facts, "Time", SO.clock(row.at) + (row.event && row.event.duration_ms !== null ? " (" + row.event.duration_ms + " ms)" : ""));
    if (row.f) pair(facts, "Finding", row.f.title);
    if (row.event && !row.step) {
      pair(facts, "Action", row.event.action);
      if (row.event.status) pair(facts, "Status", row.event.status);
    }
    if (row.event && row.event.url) pair(facts, "Request", "GET " + row.event.url);
    box.appendChild(facts);
    if (row.step && row.step.location) box.appendChild(SO.artifact(row.step.location));
    if (row.step && row.step.kind === "missing" && row.step.searched.length) box.appendChild(SO.searched(row.step));
    if (row.source === "probe" && row.event) {
      box.appendChild(SO.el("p", "vx-note vx-gap", "Safe: a GET request with an invalid token, so nothing could be redeemed or changed."));
    }
    var actions = SO.el("div", "vx-actions");
    if (row.f) actions.appendChild(vx.link("Open the finding \u2192", SO.findingHref(row.f.id)));
    if (row.event && row.event.url) actions.appendChild(vx.copy("Copy as curl", SO.curl(row.event.url)));
    box.appendChild(actions);
    return box;
  }

  function select(row, tr) {
    state.selected = row;
    Array.prototype.forEach.call(body.querySelectorAll("tr.vx-ev"), function (other) {
      other.setAttribute("aria-selected", String(other === tr));
    });
    side.textContent = "";
    side.appendChild(sideFor(row));
    if (window.matchMedia && window.matchMedia("(max-width: 900px)").matches) side.scrollIntoView({block: "nearest"});
  }

  function visible() {
    return all.filter(function (row) {
      return state.sources[row.source] && (!state.n || String(row.n) === state.n) &&
        (!state.rule || (row.hit && row.hit.rule === state.rule)) &&
        (!state.text || row.haystack.indexOf(state.text) >= 0);
    }).sort(function (a, b) {
      if (state.sort === "problem" && (a.n || 1e9) !== (b.n || 1e9)) return (a.n || 1e9) - (b.n || 1e9);
      return a.at < b.at ? -1 : a.at > b.at ? 1 : a.order - b.order;
    });
  }

  function haystack(row) {
    var parts = [row.text, row.where, SOURCES[row.source] || ""];
    if (row.f) parts.push(row.f.headline, row.f.title, row.f.check_id);
    if (row.hit) parts.push(row.hit.rule, JSON.stringify(row.hit.group));
    if (row.step && row.step.location) parts.push(row.step.location.snippet);
    if (row.step) parts = parts.concat(row.step.searched);
    return SO.shown(parts.join(" ")).toLowerCase();
  }

  SO.secRoutes.explorer = function (arg, params) {
    state.rule = params.rule || "";
    if (state.rule) {
      /* A rule's hits are log rows: show them, whatever was filtered out on an earlier visit. */
      state.sources.logs = true;
      if (sourceChips.logs) sourceChips.logs.setAttribute("aria-pressed", "true");
      state.n = "";
      if (findingSelect) findingSelect.value = "";
    }
    ruleChip.hidden = !state.rule;
    ruleChip.firstChild.textContent = SO.shown("Rule " + state.rule);
    draw();
  };

  SO.register(function explorer() {
    vx = SO.vx;
    var view = document.getElementById("view-explorer");
    all = SO.explorerRows();
    all.forEach(function (row) { row.haystack = haystack(row); });
    Object.keys(SOURCES).forEach(function (key) { state.sources[key] = true; });

    var head = SO.el("div", "vx-page-head vx-page-head-tight");
    var exporter = vx.button("Export CSV");
    exporter.id = "export-csv";
    var right = SO.el("div", "vx-actions vx-actions-head");
    countLabel = SO.el("p", "vx-label");
    countLabel.id = "ex-count";
    SO.add(right, countLabel, exporter);
    SO.add(head, SO.el("h1", "vx-page-title", "Explorer"), right);
    view.appendChild(head);

    var bar = SO.el("div", "vx-filters");
    var seg = SO.el("div", "vx-seg vx-seg-sev");
    seg.setAttribute("role", "group");
    seg.setAttribute("aria-label", "Sources");
    Object.keys(SOURCES).forEach(function (key) {
      var count = all.filter(function (row) { return row.source === key; }).length;
      if (!count) return;
      var chip = SO.el("button");
      chip.type = "button";
      chip.setAttribute("data-source", key);
      chip.setAttribute("aria-pressed", "true");
      SO.add(chip, SO.el("span", null, SOURCES[key]), SO.el("span", "vx-n", count));
      chip.addEventListener("click", function () {
        state.sources[key] = !state.sources[key];
        chip.setAttribute("aria-pressed", String(state.sources[key]));
        draw();
      });
      sourceChips[key] = chip;
      seg.appendChild(chip);
    });
    var problem = findingSelect = SO.el("select", "vx-select");
    problem.setAttribute("aria-label", "Finding");
    problem.appendChild(SO.el("option", null, "Every finding"));
    problem.firstChild.value = "";
    SO.problems.forEach(function (p) {
      var option = SO.el("option", null, p.f.check_id + ": " + p.f.title);
      option.value = String(p.n);
      problem.appendChild(option);
    });
    problem.addEventListener("change", function () { state.n = problem.value; draw(); });
    var group = SO.el("select", "vx-select");
    group.setAttribute("aria-label", "Group by");
    [["none", "No grouping"], ["problem", "Group by finding"], ["source", "Group by source"]].forEach(function (item) {
      var option = SO.el("option", null, item[1]);
      option.value = item[0];
      group.appendChild(option);
    });
    group.addEventListener("change", function () { state.group = group.value; draw(); });
    ruleChip = SO.el("a", "vx-chip-btn");
    ruleChip.href = "#security/explorer";
    ruleChip.id = "ex-rule";
    ruleChip.hidden = true;
    SO.add(ruleChip, SO.el("span", null, "Rule"), SO.el("span", "vx-chip-n", "\u00d7"));
    var search = SO.el("input", "vx-input");
    search.type = "search";
    search.placeholder = "Search events, files, values";
    search.setAttribute("aria-label", "Search evidence");
    search.addEventListener("input", function () { state.text = search.value.trim().toLowerCase(); draw(); });
    SO.add(bar, seg, problem, group, ruleChip, search);
    view.appendChild(bar);

    var grid = SO.el("div", "vx-ex");
    var wrap = SO.el("div", "vx-ex-table vx-panel");
    var table = SO.el("table", "vx-table");
    table.setAttribute("aria-label", "Evidence");
    var top = SO.el("tr");
    function sortable(label, key) {
      var th = SO.el("th");
      var button = SO.el("button", "vx-sort", label);
      button.type = "button";
      button.addEventListener("click", function () { state.sort = key; draw(); });
      th.appendChild(button);
      return th;
    }
    SO.add(top, sortable("Time", "time"), SO.el("th", null, "Source"), sortable("Check", "problem"),
            SO.el("th", null, "Event"), SO.el("th", null, "Where"));
    body = SO.el("tbody");
    SO.add(table, SO.add(SO.el("thead"), top), body);
    wrap.appendChild(table);
    side = SO.el("aside", "vx-ex-side vx-panel");
    side.setAttribute("aria-live", "polite");
    SO.add(grid, wrap, side);
    view.appendChild(grid);

    draw = function () {
      body.textContent = "";
      var rows = visible(), current = null;
      /* The count says how many rows show, so a filtered page (or its print) is not taken for the whole. */
      countLabel.textContent = (rows.length === all.length ? "" : rows.length + " of ") + SO.plural(all.length, "row");
      rows.forEach(function (row) {
        var key = state.group === "problem" ? (row.f ? row.f.check_id + ": " + row.f.title : row.hit ? "Other log hits" :
          "Scan activity") : state.group === "source" ? SOURCES[row.source] : null;
        if (key !== null && key !== current) {
          current = key;
          var cell = SO.el("td", "vx-label", key);
          cell.colSpan = 5;
          body.appendChild(SO.add(SO.el("tr", "vx-group-row"), cell));
        }
        var tr = SO.el("tr", "vx-ev");
        tr.tabIndex = 0;
        tr.setAttribute("aria-selected", String(state.selected === row));
        var bad = (row.step && (row.step.verdict === "unsafe" || row.step.kind === "flaw" || row.step.kind === "missing")) ||
          (row.hit && (row.hit.level === "critical" || row.hit.level === "high"));
        SO.add(tr, SO.el("td", "vx-mono vx-dim", row.hit ? dayClock(row.at) : SO.clock(row.at)),
                SO.el("td", "vx-mono", SOURCES[row.source] || row.source),
                SO.el("td", "vx-mono vx-dim", row.f ? row.f.check_id : ""),
                SO.el("td", row.hit && bad ? "vx-hot" : bad ? "is-bad" : null, row.text),
                SO.el("td", "vx-mono vx-dim", row.where));
        tr.addEventListener("click", function () { select(row, tr); });
        tr.addEventListener("keydown", function (event) {
          if (event.key !== "Enter" && event.key !== " ") return;
          event.preventDefault();
          select(row, tr);
        });
        body.appendChild(tr);
      });
      if (!rows.length) {
        var empty = SO.el("td", "vx-note", "No evidence matches these filters.");
        empty.colSpan = 5;
        body.appendChild(SO.add(SO.el("tr"), empty));
      }
      if (!state.selected || rows.indexOf(state.selected) < 0) {
        side.textContent = "";
        side.appendChild(SO.el("p", "vx-note vx-empty", "Select a row to see its evidence."));
      }
    };

    exporter.addEventListener("click", function () {
      var blob = new Blob(["\ufeff" + SO.toCsv(visible())], {type: "text/csv;charset=utf-8"});
      var link = SO.el("a");
      link.href = URL.createObjectURL(blob);
      link.download = "evidence.csv";
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      setTimeout(function () { URL.revokeObjectURL(link.href); }, 1000);
    });

    draw();
  });

  SO.selftests.push(
    {name: "csv_formula", run: function () { return SO.csvCell("=HYPERLINK(\"x\")") === "\"'=HYPERLINK(\"\"x\"\")\""; }},
    {name: "csv_prefixes", run: function () {
      /* A carriage return is written out by name (csv_hidden), which no spreadsheet reads as a formula. */
      return ["+1", "-1", "@a", "\tx"].every(function (v) { return SO.csvCell(v).charAt(1) === "'"; }) &&
        SO.csvCell("\rx") === "\"[U+000D]x\"" && SO.csvCell("plain, text") === "\"plain, text\"";
    }},
    {name: "csv_hidden", run: function () {
      /* A bidirectional control or a tag character is written out, as on the page, so a spreadsheet cannot show a
         log value reversed or carry hidden text; one at the start does not hide a formula either. */
      return SO.csvCell("a\u202Eb") === "\"a[U+202E]b\"" && SO.csvCell("\uDB40\uDC41") === "\"[U+E0041]\"" &&
        SO.csvCell("\u200B=1+1") === "\"[U+200B]=1+1\"" && SO.csvCell("a\u001B[2Jb") === "\"a[U+001B][2Jb\"";
    }},
    {name: "curl_quoting", run: function () { return SO.curl("https://x.example/?a='b'") === "curl -i 'https://x.example/?a='\\''b'\\'''"; }},
    {name: "explorer_rows", run: function () {
      /* Counted from the report itself: every trace step, every scan event no step names, every log hit. */
      var linked = {};
      R.findings.forEach(function (f) { f.trace.forEach(function (step) { if (step.event) linked[step.event] = true; }); });
      var want = R.findings.reduce(function (sum, f) { return sum + f.trace.length; }, 0) +
        (R.run.activity || []).filter(function (event) { return !linked[event.id]; }).length +
        ((R.hunt && R.hunt.hits) || []).length;
      var before = state.rule;
      state.rule = "";
      draw();
      var ok = document.querySelectorAll("#view-explorer tr.vx-ev").length === want;
      state.rule = before;
      draw();
      return ok;
    }},
    {name: "hit_rows", run: function () {
      var hits = SO.explorerRows().filter(function (row) { return row.hit; }).length;
      return hits === ((R.hunt && R.hunt.hits) || []).length;
    }},
    {name: "explorer: a rule link shows its hits, whatever was filtered before", run: function () {
      var hits = (R.hunt && R.hunt.hits) || [];
      if (!hits.length) return true;
      var rule = hits[0].rule, want = hits.filter(function (hit) { return hit.rule === rule; }).length;
      var sources = state.sources.logs, n = state.n, before = state.rule;
      state.sources.logs = false;
      state.n = "1";
      SO.secRoutes.explorer("", {rule: rule});
      var shown = document.querySelectorAll("#view-explorer tr.vx-ev").length;
      state.sources.logs = sources;
      sourceChips.logs.setAttribute("aria-pressed", String(sources));
      state.n = n;
      SO.secRoutes.explorer("", before ? {rule: before} : {});
      return shown === want;
    }},
    {name: "explorer: rows answer the keyboard", run: function () {
      var first = document.querySelector("#view-explorer tr.vx-ev");
      if (!first) return all.length === 0;
      first.dispatchEvent(new KeyboardEvent("keydown", {key: " ", bubbles: true}));
      var shown = first.tabIndex === 0 && !!side.querySelector(".vx-side-body");
      state.selected = null;
      draw();
      return shown;
    }},
    {name: "explorer: selecting a row shows its proof", run: function () {
      var first = document.querySelector("#view-explorer tr.vx-ev");
      if (!first) return all.length === 0;
      first.click();
      var shown = !!side.querySelector(".vx-side-body");
      state.selected = null;
      draw();
      return shown;
    }},
    {name: "explorer: a standing setting is tagged and timed by its last change", run: function () {
      /* Each log hit's row, selected: a setting as it stands says so in its row, is tagged Standing and gives its
         time as Last changed; a change does none of that and gives its time as When. */
      var before = {rule: state.rule, n: state.n, logs: state.sources.logs}, ok = true;
      state.rule = "";
      state.n = "";
      state.sources.logs = true;
      draw();
      var rows = visible(), trs = body.querySelectorAll("tr.vx-ev");
      rows.forEach(function (row, i) {
        if (!row.hit || !ok) return;
        trs[i].click();
        var standing = !!row.hit.standing, first = side.querySelector("dt");
        var tags = Array.prototype.map.call(side.querySelectorAll(".vx-dtags .vx-tag"), function (tag) {
          return tag.textContent;
        });
        ok = (tags.indexOf("Standing") >= 0) === standing && !!first &&
          first.textContent === (standing ? "Last changed" : "When") &&
          (trs[i].cells[3].textContent.indexOf("Standing: ") === 0) === standing;
      });
      state.rule = before.rule;
      state.n = before.n;
      state.sources.logs = before.logs;
      state.selected = null;
      draw();
      return ok;
    }}
  );
})();
