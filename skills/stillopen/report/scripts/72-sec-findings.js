/* Security Findings: the list with its filters (kept in the URL) and the selected finding's detail beside it.
   #security/findings/<id>?sev=&area=&found=&signs=1&conf=&q= */
(function () {
  "use strict";
  var SO = window.SO, R = SO.R, V = SO.V, vx = SO.vx, H = R.hunt || null;
  var FILTERS = ["sev", "area", "found", "signs", "live", "conf", "q"];
  var FOUND = [["code", "Code check"], ["config", "Settings check"], ["reasoning", "Reasoning"], ["probe", "Live test"]];
  var state = {params: {}, id: ""};
  var rows = [], chips = [], page, list, detail, showing, frame, signsChip, selects = {}, search, empty, opened = "";
  /* No prototype: a link to #security/findings/constructor names no finding. */
  var byId = Object.create(null);
  R.findings.forEach(function (f) { byId[f.id] = f; });
  var labels = Object.create(null);
  ((H && H.sources) || []).forEach(function (source) { labels[source.source] = source.label; });
  /* Confidence in words: Strong evidence, Likely, Possible. */
  var SURE = {};
  V.security.confidence.forEach(function (row) { SURE[row.confidence] = row.label; });
  function sure(f) { return SURE[f.confidence] || f.confidence; }
  /* Seen live: the live scan saw something, which is not proof; confirmed live is (live=1). */
  function seenOnly(f) { return !!f.observed_live && !f.confirmed_live; }

  function hasSigns(f) { return !!(f.hunt && f.hunt.status === "signs"); }

  function matches(f, p) {
    if (p.sev && SO.sev(f.severity) !== p.sev) return false;
    if (p.area && f.category !== p.area) return false;
    if (p.found && f.kind !== p.found) return false;
    if (p.conf && f.confidence !== p.conf) return false;
    if (p.signs && !hasSigns(f)) return false;
    if (p.live === "seen" ? !seenOnly(f) : p.live && !f.confirmed_live) return false;
    if (p.q) {
      var text = [f.check_id, f.title, f.headline].concat(f.files.map(function (loc) { return loc.path; }));
      if (text.join(" ").toLowerCase().indexOf(p.q.toLowerCase()) < 0) return false;
    }
    return true;
  }

  function query() { return SO.query(state.params); }
  function hashFor(id) {
    var q = query();
    return "#security/findings" + (id ? "/" + encodeURIComponent(id) : "") + (q ? "?" + q : "");
  }

  /* Draw the filters' state, then show the rows that match. */
  function apply() {
    var p = state.params, shown = 0;
    chips.forEach(function (chip) { chip.setAttribute("aria-pressed", String(chip.getAttribute("data-sev") === (p.sev || ""))); });
    signsChip.setAttribute("aria-pressed", String(!!p.signs));
    Object.keys(selects).forEach(function (key) { selects[key].value = p[key] || ""; });
    /* Only rewrite the box when the filter differs from what is typed, so spaces being typed stay. */
    if (search.value.trim() !== (p.q || "")) search.value = p.q || "";
    rows.forEach(function (row) {
      var ok = matches(row.f, p);
      row.node.hidden = !ok;
      row.node.href = SO.findingHref(row.f.id) + (query() ? "?" + query() : "");
      if (ok) shown += 1;
    });
    showing.textContent = "Showing " + shown + " of " + rows.length;
    empty.hidden = shown > 0;
  }

  /* A filter changed here: keep it in the URL without leaving the page. */
  function update(key, value) {
    if (value) state.params[key] = value; else delete state.params[key];
    if (history.replaceState) history.replaceState(null, "", hashFor(state.id));
    apply();
  }

  function rowFor(f) {
    var row = SO.el("a", "vx-frow");
    row.href = SO.findingHref(f.id);
    SO.add(row, SO.sevTag(f.severity), SO.el("span", "vx-mono vx-dim", f.check_id),
            SO.el("span", "vx-frow-title", f.title), SO.el("span", "vx-mono vx-dim vx-frow-conf", sure(f)),
            hasSigns(f) ? SO.el("span", "vx-hot vx-mono", SO.plural(f.hunt.hits, "hit")) : SO.el("span"));
    return row;
  }

  function select(name, label, options) {
    var box = SO.el("select", "vx-select");
    box.id = "fx-" + name;
    box.setAttribute("aria-label", label);
    [["", label]].concat(options).forEach(function (pair) {
      var option = SO.el("option", null, pair[1]);
      option.value = pair[0];
      box.appendChild(option);
    });
    box.addEventListener("change", function () { update(name, box.value); });
    selects[name] = box;
    return box;
  }

  function filters() {
    var bar = SO.el("div", "vx-filters");
    bar.setAttribute("role", "group");
    bar.setAttribute("aria-label", "Filter the findings");
    var sevs = SO.el("div", "vx-seg vx-seg-sev");
    [["", "All", V.counts.findings]].concat(V.counts.severity.filter(function (row) { return row.count; })
      .map(function (row) { return [row.severity, SO.SEV_NAME[row.severity], row.count]; })).forEach(function (item) {
      var chip = SO.el("button");
      chip.type = "button";
      chip.setAttribute("data-sev", item[0]);
      SO.add(chip, SO.el("span", null, item[1]), SO.el("span", "vx-n", item[2]));
      chip.addEventListener("click", function () { update("sev", item[0]); });
      chips.push(chip);
      sevs.appendChild(chip);
    });
    signsChip = SO.el("button", "vx-chip-btn");
    signsChip.type = "button";
    signsChip.id = "fx-signs";
    SO.add(signsChip, SO.el("span", null, "Signs in logs"), SO.el("span", "vx-chip-n", V.security.signs));
    signsChip.addEventListener("click", function () { update("signs", state.params.signs ? "" : "1"); });
    search = SO.el("input", "vx-input");
    search.type = "search";
    search.id = "fx-q";
    search.placeholder = "Search checks, titles, files";
    search.setAttribute("aria-label", "Search findings");
    search.addEventListener("input", function () { update("q", search.value.trim()); });
    SO.add(bar, sevs,
            select("area", "All areas", V.counts.areas.map(function (row) { return [row.area, row.name]; })),
            select("found", "Found by", FOUND),
            select("conf", "Any confidence", V.security.confidence.map(function (row) { return [row.confidence, row.label]; })),
            signsChip, search);
    return bar;
  }

  /* --- The detail ---------------------------------------------------------------------------------------- */

  function section(title, body) {
    var box = SO.el("section", "vx-dsec");
    SO.add(box, SO.el("h3", "vx-label", title), body);
    return box;
  }
  function cap(text) { return text ? text.charAt(0).toUpperCase() + text.slice(1) : ""; }
  function outLink(text, href) {
    var link = SO.el("a", "vx-out", text);
    link.href = href;
    link.rel = "noopener noreferrer";
    link.target = "_blank";
    return link;
  }

  function header(f) {
    var head = SO.el("header", "vx-dhead");
    var tags = SO.el("div", "vx-dtags");
    var card = V.plain.cards[f.id];
    SO.add(tags, SO.sevTag(f.severity), card ? SO.el("span", "vx-tag", card.urgency) : null,
            SO.el("span", "vx-mono", f.check_id));
    (f.cwe || []).forEach(function (n) {
      tags.appendChild(outLink("CWE-" + n, "https://cwe.mitre.org/data/definitions/" + n + ".html"));
    });
    if (f.asvs && f.asvs.length) tags.appendChild(SO.el("span", "vx-mono vx-dim", "ASVS " + f.asvs.join(", ")));
    SO.add(tags, SO.el("span", "vx-mono vx-dim vx-dconf", sure(f)),
            SO.el("span", "vx-mono vx-dim", SO.FOUND_BY[f.kind] || f.kind),
            card ? SO.evidenceTags(card.evidence, false) : null);
    SO.add(head, tags, SO.el("h2", "vx-dtitle", f.title), SO.el("p", "vx-note", f.headline));
    return head;
  }

  function happen(f) {
    var box = SO.el("div", "vx-stackv");
    if (f.risk) box.appendChild(SO.el("p", "vx-dtext", f.risk));
    if (f.impact) box.appendChild(SO.el("p", "vx-dtext", f.impact));
    return box;
  }

  function sva(f) {
    var grid = SO.el("div", "vx-sva");
    [["Should", f.should], ["Actually", f.actually]].forEach(function (pair, i) {
      var cell = SO.el("div", "vx-sva-cell" + (i ? " is-actual" : ""));
      SO.add(cell, SO.el("span", "vx-label", pair[0]), SO.el("p", null, pair[1]));
      grid.appendChild(cell);
    });
    return grid;
  }

  function evidence(f) {
    var box = SO.el("div", "vx-stackv");
    if (!f.files.length) box.appendChild(SO.el("p", "vx-note", "No file or setting is cited."));
    f.files.forEach(function (loc) { box.appendChild(SO.artifact(loc)); });
    return box;
  }

  function searched(step) {
    var box = SO.el("p", "vx-searched");
    box.appendChild(document.createTextNode("Searched for "));
    step.searched.forEach(function (pattern, i) {
      if (i) box.appendChild(document.createTextNode(i === step.searched.length - 1 ? " and " : ", "));
      box.appendChild(SO.el("code", null, pattern));
    });
    box.appendChild(document.createTextNode(": no code found."));
    if (step.mentions.length) {
      box.appendChild(document.createTextNode(" Mentioned on " + (step.mentions.length === 1 ? "line " : "lines ") +
        step.mentions.join(", ") + " only in a comment or a string, which does not count."));
    }
    return box;
  }

  SO.searched = searched;

  function isBad(step) {
    return step.verdict === "unsafe" || step.kind === "flaw" || step.kind === "missing";
  }

  /* Where a step happens, short enough for a node: a file's name and line, a setting's name, a request's method and
     path. The full place is in the step below. */
  function shortPlace(loc) {
    if (!loc || !loc.path) return "";
    if (loc.source === "file") {
      var name = loc.path.split("/").pop();
      return loc.line ? name + ":" + loc.line : name;
    }
    var text = loc.path.split("?")[0];
    return text.length > 38 ? text.slice(0, 37) + "\u2026" : text;
  }

  /* The trace as a path: one node a step, in order from where an attacker comes in to what it lets them do. The steps
     that are the flaw are marked, and the impact stands out. A node jumps to its step in the list below. */
  function attackPath(f, list) {
    var row = SO.el("ol", "vx-path");
    row.setAttribute("aria-label", "Attack path, " + f.trace.length + (f.trace.length === 1 ? " step" : " steps"));
    f.trace.forEach(function (step, i) {
      var kind = (SO.STEP_KINDS && SO.STEP_KINDS[step.kind]) || {label: step.kind};
      var node = SO.el("li", "vx-node" + (isBad(step) ? " is-bad" : "") + (step.kind === "impact" ? " is-impact" : ""));
      var jump = SO.el("button", "vx-node-btn");
      jump.type = "button";
      jump.title = SO.shown(step.text);
      SO.add(jump, SO.el("span", "vx-node-n", vx.pad(i + 1)), SO.el("span", "vx-node-kind", kind.label),
             shortPlace(step.location) ? SO.el("span", "vx-node-at", shortPlace(step.location)) : null);
      jump.addEventListener("click", function () {
        var target = list.children[i];
        if (!target) return;
        target.scrollIntoView({block: "nearest"});
        target.classList.remove("is-lit");
        void target.offsetWidth;
        target.classList.add("is-lit");
      });
      node.appendChild(jump);
      row.appendChild(node);
    });
    return row;
  }

  function trace(f) {
    var list = SO.el("ol", "vx-trace");
    f.trace.forEach(function (step, i) {
      var kind = (SO.STEP_KINDS && SO.STEP_KINDS[step.kind]) || {label: step.kind};
      var bad = isBad(step);
      var item = SO.el("li", "vx-step" + (bad ? " is-bad" : ""));
      var head = SO.el("div", "vx-step-head");
      SO.add(head, SO.el("span", "vx-step-n", vx.pad(i + 1)),
              SO.el("span", "vx-tag" + (bad ? " vx-tag-ink" : ""), kind.label + (step.verdict === "safe" ? ", control" : "")),
              SO.el("span", "vx-step-text", step.text));
      var when = SO.timing ? SO.timing(step) : null;
      if (when) head.appendChild(SO.el("span", "vx-step-time", when));
      item.appendChild(head);
      if (step.location) item.appendChild(SO.artifact(step.location));
      if (step.kind === "missing" && step.searched.length) item.appendChild(searched(step));
      list.appendChild(item);
    });
    return f.trace.length > 1 ? SO.add(SO.el("div", "vx-trace-box"), attackPath(f, list), list) : list;
  }

  function exploit(f) {
    var list = SO.el("ol", "vx-steps");
    f.exploit_path.forEach(function (text, i) {
      var broken = i + 1 === f.broken_step;
      var item = SO.el("li", broken ? "vx-broken" : null);
      item.appendChild(SO.el("span", null, text));
      if (broken) item.appendChild(SO.el("span", "vx-tag vx-tag-ink", "Breaks here"));
      list.appendChild(item);
    });
    return list;
  }

  function codeLines(text, lang) {
    var art = SO.el("div", "artifact");
    var pre = SO.el("pre", "code");
    text.split("\n").forEach(function (line) { pre.appendChild(SO.add(SO.el("div", "ln"), SO.el("span", "g", ""), SO.highlight(line, lang))); });
    art.appendChild(pre);
    return art;
  }

  function fix(f) {
    var box = SO.el("div", "vx-stackv");
    if (f.fix.explanation) box.appendChild(SO.el("p", "vx-dtext", f.fix.explanation));
    if (f.fix.diff) {
      var diff = SO.el("div", "artifact");
      diff.appendChild(SO.diffBlock(f.fix.diff));
      box.appendChild(diff);
    }
    var prompt = SO.el("div", "vx-prompt");
    var head = SO.el("div", "vx-prompt-head");
    SO.add(head, SO.el("span", "vx-label", "Paste this to Claude"), vx.copy("Copy fix for Claude", f.fix_prompt));
    SO.add(prompt, head, SO.el("code", "vx-prompt-text", f.fix_prompt));
    box.appendChild(prompt);
    return box;
  }

  function detection(f) {
    var box = SO.el("div", "vx-stackv");
    var signals = SO.el("ul", "vx-list");
    f.detection.log_signals.forEach(function (signal) { signals.appendChild(SO.el("li", null, signal)); });
    var head = SO.el("div", "vx-prompt-head");
    SO.add(head, SO.el("span", "vx-label", "Sigma rule"), vx.copy("Copy rule", f.detection.sigma_rule));
    SO.add(box, signals, head, codeLines(f.detection.sigma_rule, "yaml"));
    return box;
  }

  function hitTable(hits) {
    var table = SO.el("table", "vx-table");
    table.setAttribute("aria-label", "First hits");
    var top = SO.el("tr");
    ["When", "Source", "What happened", "Evidence"].forEach(function (name) { top.appendChild(SO.el("th", null, name)); });
    table.appendChild(SO.add(SO.el("thead"), top));
    var body = SO.el("tbody");
    hits.forEach(function (hit) {
      var tr = SO.el("tr", "vx-hit");
      SO.add(tr, SO.el("td", "vx-mono", vx.when(hit.time)), SO.el("td", null, labels[hit.source] || hit.source),
              SO.el("td", null, hit.summary), SO.el("td", "vx-mono vx-dim", hit.events.length ? hit.events[0].ref : ""));
      body.appendChild(tr);
    });
    table.appendChild(body);
    return table;
  }

  function inLogs(f) {
    var box = SO.el("div", "vx-stackv");
    var h = f.hunt;
    if (!H) { box.appendChild(SO.el("p", "vx-note", V.hunt.note)); return box; }
    if (!h) { box.appendChild(SO.el("p", "vx-note", "No log rule looks for this.")); return box; }
    var where = (h.sources || []).join(" and "), title, text;
    if (h.status === "signs") {
      title = "Signs of use in your logs";
      text = SO.plural(h.hits, "hit") + " in your " + where + " logs, from " + SO.localTime(h.first, true) + " to " +
        SO.localTime(h.last, true) + ".";
    } else if (h.status === "none_seen") {
      title = "No signs of this in your logs";
      text = "Looked at " + where + " logs from " + SO.localTime(h.window.from, true) + " to " +
        SO.localTime(h.window.to, true) + ". Anything older is gone: providers keep logs for a limited time.";
    } else if (h.status === "blind") {
      title = "Your logs could not show this";
      text = cap(h.reason) + ", which this check needs.";
    } else {
      title = "Not checked in your logs";
      text = cap(h.reason) + ".";
    }
    var status = SO.el("div", "vx-logstatus");
    SO.add(status, SO.el("strong", h.status === "signs" ? "vx-hot" : null, title), SO.el("span", null, text));
    box.appendChild(status);
    if (h.status !== "signs") return box;
    var hits = H.hits.filter(function (hit) { return hit.rule === h.rule; });
    var first = hits.slice(0, 5), more = hits.length + ((H.truncated || {})[h.rule] || 0) - first.length;
    box.appendChild(hitTable(first));
    if (more > 0) box.appendChild(SO.el("p", "vx-note", "And " + SO.plural(more, "more hit") + "."));
    box.appendChild(vx.link("Open in Explorer \u2192", "#security/explorer?rule=" + encodeURIComponent(h.rule)));
    return box;
  }

  function references(f) {
    var list = SO.el("ul", "vx-list vx-refs");
    (f.references || []).forEach(function (text) {
      if (text.indexOf("cwe.mitre.org") >= 0) return;  /* the header already links each CWE */
      var match = /^(.*?)\s*:?\s*(https:\/\/\S+)$/.exec(text);
      list.appendChild(SO.add(SO.el("li"), match ? outLink(match[1] || match[2], match[2]) : text));
    });
    return list;
  }

  /* A review of the code doubted this finding but kept it: it is high, critical or seen in the logs. It comes after
     the evidence and the trace, so the finding is read before the doubt. */
  function reviewNote(f) {
    var box = SO.el("div", "vx-stackv");
    SO.add(box, SO.el("p", "vx-note", V.security.aside.kept_note + " It stays in the list because " +
                      f.review.kept_because + "."),
            SO.el("p", "vx-dtext", f.review.label + ". " + f.review.reason));
    f.review.evidence.forEach(function (loc) { box.appendChild(SO.artifact(loc)); });
    return box;
  }

  /* The findings a review of the code set aside: never deleted, each with what it reported, why it was set aside and
     the lines that show it. */
  function setAside() {
    var list = R.set_aside || [];
    if (!list.length) return null;
    var box = SO.el("section", "vx-aside");
    box.id = "fx-aside";
    box.setAttribute("aria-label", V.security.aside.title);
    SO.add(box, SO.el("h2", "vx-label", V.security.aside.title), SO.el("p", "vx-note", V.security.aside.note));
    list.forEach(function (f) {
      var item = SO.el("article", "vx-aside-item");
      var tags = SO.el("div", "vx-dtags");
      SO.add(tags, SO.sevTag(f.severity), SO.el("span", "vx-mono", f.check_id),
              SO.el("span", "vx-mono vx-dim", SO.locationLabel(f.files[0])));
      SO.add(item, tags, SO.el("h3", "vx-aside-title", f.title), SO.el("p", "vx-note", f.headline),
              SO.el("p", "vx-dtext", f.review.label + ". " + f.review.reason));
      f.review.evidence.forEach(function (loc) { item.appendChild(SO.artifact(loc)); });
      box.appendChild(item);
    });
    return box;
  }

  /* Everything about one finding, top to bottom. */
  SO.findingDetail = function (f) {
    var box = SO.el("article", "vx-detail");
    var body = SO.el("div", "vx-dbody");
    var logs = section("In your logs", inLogs(f));
    logs.id = "fx-logs";
    var refs = section("References", references(f));
    refs.id = "fx-refs";
    SO.add(body, section("Should and actually", sva(f)), section("What could happen", happen(f)),
            section("Evidence", evidence(f)), section("Trace", trace(f)),
            f.review ? section("Reviewer's note", reviewNote(f)) : null,
            section("Exploit path", exploit(f)), section("Fix", fix(f)), section("Detection", detection(f)), logs,
            refs);
    SO.add(box, header(f), body);
    if (SO.hooks.glossify) SO.hooks.glossify(body);
    return box;
  };

  function show(id) {
    state.id = byId[id] ? id : "";
    rows.forEach(function (row) {
      if (row.f.id === state.id) row.node.setAttribute("aria-current", "true");
      else row.node.removeAttribute("aria-current");
    });
    detail.textContent = "";
    frame.classList.toggle("is-open", !!state.id);
    if (!state.id) {
      opened = "";
      detail.appendChild(SO.el("p", "vx-note vx-empty", "Select a finding to see its evidence."));
      return;
    }
    var back = vx.link("\u2190 All findings", hashFor(""), "vx-back");
    SO.add(detail, back, SO.findingDetail(byId[state.id]));
    /* A newly opened finding starts at its top, wherever the list was scrolled to. */
    if (state.id !== opened && frame.getBoundingClientRect().top < 0) frame.scrollIntoView({block: "start"});
    opened = state.id;
  }

  SO.secRoutes.findings = function (arg, params) {
    state.params = {};
    FILTERS.forEach(function (key) { if (params[key]) state.params[key] = params[key]; });
    state.id = arg;
    apply();
    show(arg);
  };

  SO.register(function findings() {
    page = document.getElementById("view-findings");
    var head = SO.el("div", "vx-page-head vx-page-head-tight");
    showing = SO.el("p", "vx-label");
    showing.id = "fx-showing";
    showing.setAttribute("aria-live", "polite");
    SO.add(head, SO.el("h1", "vx-page-title", "Findings"), showing);
    frame = SO.el("div", "vx-fx");
    list = SO.el("div", "vx-fx-list");
    list.setAttribute("aria-label", "Findings");
    R.findings.forEach(function (f) {
      var row = {f: f, node: rowFor(f)};
      rows.push(row);
      list.appendChild(row.node);
    });
    empty = SO.el("p", "vx-note vx-empty", R.findings.length ? "No findings match these filters." : "No findings.");
    list.appendChild(empty);
    detail = SO.el("div", "vx-fx-detail vx-panel");
    detail.id = "fx-detail";
    SO.add(frame, list, detail);
    SO.add(page, head, V.security.left_out ? SO.el("p", "vx-note vx-left-out", V.security.left_out) : null,
            filters(), frame, setAside());
    apply();
    show("");
  });

  SO.selftests.push(
    {name: "findings: every trace step is drawn", run: function () {
      return R.findings.every(function (f) {
        var box = SO.findingDetail(f);
        var broken = f.broken_step >= 1 && f.broken_step <= f.exploit_path.length ? 1 : 0;
        var nodes = box.querySelectorAll(".vx-node");
        return box.querySelectorAll(".vx-step").length === f.trace.length &&
          nodes.length === (f.trace.length > 1 ? f.trace.length : 0) &&
          box.querySelectorAll(".vx-node.is-bad").length === (f.trace.length > 1 ? f.trace.filter(isBad).length : 0) &&
          box.querySelectorAll(".vx-broken").length === broken &&
          box.querySelectorAll("h3").length === 9 + (f.review ? 1 : 0);
      });
    }},
    {name: "findings: each finding set aside is listed with its reason", run: function () {
      var list = R.set_aside || [], box = document.getElementById("fx-aside");
      if (!list.length) return box === null;
      var items = box.querySelectorAll(".vx-aside-item");
      return items.length === list.length && list.every(function (f, i) {
        return items[i].querySelectorAll(".artifact").length === f.review.evidence.length &&
          items[i].textContent.indexOf(SO.shown(f.review.reason)) >= 0;
      });
    }},
    {name: "findings: the filters match the rows", run: function () {
      /* Each filter against a test of its own, so a filter that matches() ignored would show. */
      var before = state.params, ok = true, area = (V.counts.areas[0] || {}).area || "";
      var q = R.findings.length ? R.findings[0].check_id.toLowerCase() : "x";
      [[{sev: "critical"}, function (f) { return f.severity === "critical"; }],
       [{area: area}, function (f) { return f.category === area; }],
       [{found: "config"}, function (f) { return f.kind === "config"; }],
       [{conf: "high"}, function (f) { return f.confidence === "high"; }],
       [{signs: "1"}, function (f) { return !!f.hunt && f.hunt.status === "signs"; }],
       [{live: "1"}, function (f) { return !!f.confirmed_live; }],
       [{live: "seen"}, seenOnly],
       [{q: q}, function (f) { return f.check_id.toLowerCase().indexOf(q) >= 0 || f.title.toLowerCase().indexOf(q) >= 0; }],
       [{q: "no such words here"}, function () { return false; }]].forEach(function (item) {
        var params = item[0];
        state.params = params;
        apply();
        var want = R.findings.filter(item[1]).length;
        ok = ok && document.querySelectorAll("#view-findings .vx-frow:not([hidden])").length === want &&
          showing.textContent === "Showing " + want + " of " + R.findings.length;
      });
      state.params = before;
      apply();
      return ok;
    }},
    {name: "findings: sentences keep a readable length", run: function () {
      /* However wide the screen, a sentence in the detail stays within about 90 characters. */
      if (!R.findings.length) return true;
      var before = SO.shell.current, params = state.params;
      SO.showView("findings");
      SO.secRoutes.findings(R.findings[0].id, {});
      var text = detail.querySelector(".vx-dtext");
      var probe = SO.el("span", "vx-dtext", "0000000000");
      probe.style.position = "absolute";
      detail.appendChild(probe);
      var ch = probe.getBoundingClientRect().width / 10, wide = text.getBoundingClientRect().width;
      detail.removeChild(probe);
      SO.secRoutes.findings("", params);
      var ok = ch > 0 && wide <= 92 * ch;
      /* So does the description of a rule opened in Log hunt. */
      if (V.rules.length && SO.secRoutes.logs) {
        SO.showView("logs");
        SO.secRoutes.logs(V.rules[0].id);
        var description = document.querySelector("#lh-rule .vx-dtext");
        ok = ok && !!description && description.getBoundingClientRect().width <= 92 * ch;
        SO.secRoutes.logs("");
      }
      SO.showView(before && before.path === "security" ? before.page : null);
      return ok;
    }},
    {name: "findings: a long step or fix wraps inside the detail", run: function () {
      /* A route or file name from the project can be one long word: the finding with the longest one keeps its trace
         steps and its fix inside the detail, so the page never gets wider than the window. */
      function longest(f) {
        return f.trace.map(function (step) { return step.text; }).concat([f.fix_prompt]).join(" ").split(/\s+/)
          .reduce(function (most, word) { return Math.max(most, word.length); }, 0);
      }
      if (!R.findings.length) return true;
      var f = R.findings.slice().sort(function (a, b) { return longest(b) - longest(a); })[0];
      var before = SO.shell.current, params = state.params, ok = true;
      SO.showView("findings");
      SO.secRoutes.findings(f.id, {});
      var edge = detail.getBoundingClientRect().right + 1;
      Array.prototype.forEach.call(detail.querySelectorAll(".vx-step-text, .vx-prompt-text"), function (node) {
        ok = ok && node.getBoundingClientRect().right <= edge;
      });
      SO.secRoutes.findings("", params);
      SO.showView(before && before.path === "security" ? before.page : null);
      return ok;
    }},
    {name: "findings: the search keeps what is typed", run: function () {
      var before = search.value;
      search.value = "payment ";
      search.dispatchEvent(new Event("input"));
      var kept = search.value === "payment ";
      search.value = before;
      search.dispatchEvent(new Event("input"));
      return kept;
    }},
    {name: "findings: opening a finding shows its top", run: function () {
      if (R.findings.length < 2) return true;
      var before = SO.shell.current, params = state.params;
      SO.showView("findings");
      SO.secRoutes.findings(R.findings[0].id, {});
      window.scrollTo(0, document.documentElement.scrollHeight);
      var scrolled = window.pageYOffset > 0;
      SO.secRoutes.findings(R.findings[R.findings.length - 1].id, {});
      var top = frame.getBoundingClientRect().top;
      SO.secRoutes.findings("", params);
      SO.showView(before && before.path === "security" ? before.page : null);
      window.scrollTo(0, 0);
      return scrolled && top >= 0 && top < window.innerHeight;
    }}
  );
})();
