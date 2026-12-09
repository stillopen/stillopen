/* The plain path's shared parts: its page links, the problem card and the urgency counts.
   Every sentence comes from the view model (SO.V.plain) or the finding itself; this file only draws.
   No CWE, ASVS, Sigma or check ID is shown here, only inside the prompts that are copied for Claude. */
(function () {
  "use strict";
  var SO = window.SO, V = SO.V, vx = SO.vx;
  var byId = {};
  SO.problems.forEach(function (problem) { byId[problem.f.id] = problem; });
  SO.problemById = function (id) { return byId[id]; };

  var PAGES = [["home", "What to fix", "#plain"], ["all", "All problems", "#plain/all"],
               ["checked", "Checked", "#plain/checked"]];

  SO.register(function plainNav() {
    var nav = SO.el("nav", "vx-subnav");
    nav.id = "plain-nav";
    nav.setAttribute("aria-label", "Plain view pages");
    PAGES.forEach(function (page) {
      var link = SO.el("a", null, page[1]);
      link.href = page[2];
      link.setAttribute("data-page", page[0]);
      nav.appendChild(link);
    });
    var path = document.getElementById("path-plain");
    path.insertBefore(nav, path.firstChild);
  });

  /* Called by the router each time a plain page shows. */
  var shown = null;
  SO.hooks.plainPage = function (page) {
    var links = document.querySelectorAll("#plain-nav a");
    for (var i = 0; i < links.length; i++) {
      if (links[i].getAttribute("data-page") === page) links[i].setAttribute("aria-current", "page");
      else links[i].removeAttribute("aria-current");
    }
    if (shown !== null && shown !== page) window.scrollTo(0, 0);
    shown = page;
  };

  /* Why this matters: what could happen, how, the one line it rests on, and how sure we are. */
  function whyPanel(f, card) {
    var list = SO.el("dl", "vx-why");
    function row(label, value) {
      if (!value) return;
      SO.add(list, SO.el("dt", "vx-label", label), SO.add(SO.el("dd"), value));
    }
    row("What could happen", f.impact);
    if (f.exploit_path && f.exploit_path.length) {
      var steps = SO.el("ol");
      f.exploit_path.forEach(function (step) { steps.appendChild(SO.el("li", null, step)); });
      row("How someone would do it", steps);
    }
    if (card.line) row("The line it rests on", SO.el("code", "vx-line", card.line));
    row("How sure we are", card.sure);
    return list;
  }

  /* One problem as a card. number: its place in the list shown; where: an id prefix, as a problem can be on
     more than one page. */
  SO.plainCard = function (id, number, where) {
    var problem = byId[id], f = problem.f, card = V.plain.cards[id], severity = SO.sev(f.severity);
    var node = SO.el("article", "vx-card vx-panel");
    node.setAttribute("data-id", id);
    node.setAttribute("data-severity", severity);

    var top = SO.el("div", "vx-card-top");
    SO.add(top, SO.el("span", "vx-card-n", vx.pad(number)),
            SO.el("span", "vx-tag" + (severity === "critical" ? " vx-tag-hot" : ""), card.urgency),
            SO.el("span", "vx-label", card.area));
    var title = SO.el("h3", "vx-card-title", f.headline);
    title.tabIndex = -1;
    var risk = SO.el("p", "vx-card-risk", f.risk);

    var meta = SO.el("div", "vx-card-meta");
    var place = SO.el("span", "vx-card-where");
    SO.add(place, SO.el("span", "vx-label", "Where"), SO.el("span", "vx-mono", card.place));
    meta.appendChild(place);
    meta.appendChild(SO.evidenceTags(card.evidence, true));
    /* What the logs could show: signs (in red), a clean search, or logs that cannot show this. A search that
       never ran says nothing, so it is never mistaken for a clean one. */
    if (card.logs) meta.appendChild(SO.el("span", "vx-signs" + (card.signs ? " vx-hot" : ""), card.logs));

    var why = whyPanel(f, card);
    why.id = where + "-why-" + problem.n;
    why.hidden = true;
    var toggle = vx.button("Why this matters", "vx-btn-ghost vx-toggle");
    toggle.setAttribute("aria-expanded", "false");
    toggle.setAttribute("aria-controls", why.id);
    toggle.addEventListener("click", function () {
      var open = why.hidden;
      why.hidden = !open;
      toggle.setAttribute("aria-expanded", String(open));
    });

    var actions = SO.el("div", "vx-card-actions");
    SO.add(actions, vx.copy("Copy fix for Claude", f.fix_prompt), toggle,
            vx.link("See the evidence \u2192", SO.findingHref(id), "vx-card-evidence"));
    /* On paper the copy button is gone, so the fix itself prints (in code, like every other prompt). */
    var todo = SO.el("div", "vx-print-only vx-todo-fix");
    SO.add(todo, SO.el("strong", null, "Fix for Claude: "), SO.el("code", null, f.fix_prompt));
    SO.add(node, top, title, risk, meta, actions, todo, why);
    if (SO.hooks.glossify) {
      SO.hooks.glossify(risk);
      SO.hooks.glossify(why);
    }
    return node;
  };

  /* What a finding rests on, each kind a tag of its own: found in the code or your settings, Claude's reading,
     seen live, confirmed live, in your logs. On a plain card the logs line says the last, with its count. */
  SO.evidenceTags = function (evidence, plain) {
    var box = SO.el("span", "vx-card-proof");
    box.setAttribute("data-evidence", evidence.map(function (item) { return item.kind; }).join(" "));
    box.appendChild(SO.el("span", "vx-label", "Evidence"));
    evidence.forEach(function (item) {
      if (plain && item.kind === "logs") return;
      var tag = SO.el("span", "vx-tag vx-tag-ev" + (item.kind === "logs" ? " vx-tag-hot" : ""), item.label);
      tag.setAttribute("data-kind", item.kind);
      box.appendChild(tag);
    });
    return box;
  };

  /* The urgency counts as one strip of panels, each with its number and a tick bar. */
  SO.plainCounts = function () {
    var strip = SO.el("div", "vx-counts vx-panel");
    strip.id = "plain-counts";
    strip.setAttribute("data-columns", String(V.plain.counts.length));
    V.plain.counts.forEach(function (row) {
      var hot = row.severity === "critical" && row.count > 0;
      var cell = SO.el("div", "vx-count" + (hot ? " is-hot" : ""));
      cell.setAttribute("data-severity", row.severity);
      SO.add(cell, SO.el("span", "vx-label", row.label), SO.el("span", "vx-count-n", row.count),
              vx.ticks(row.count, V.counts.findings, hot));
      strip.appendChild(cell);
    });
    return strip;
  };

  SO.selftests.push({name: "plain: each card shows the kinds of evidence it rests on", run: function () {
    var cards = document.querySelectorAll("#path-plain .vx-card[data-id]");
    if (cards.length && !cards[0].querySelector(".vx-card-proof")) return false;
    for (var i = 0; i < cards.length; i++) {
      var card = V.plain.cards[cards[i].getAttribute("data-id")];
      var want = card.evidence.filter(function (item) { return item.kind !== "logs"; })
        .map(function (item) { return item.kind; }).join(" ");
      var tags = cards[i].querySelectorAll(".vx-card-proof .vx-tag-ev"), got = [];
      for (var j = 0; j < tags.length; j++) got.push(tags[j].getAttribute("data-kind"));
      if (got.join(" ") !== want) return false;
    }
    return true;
  }});

  SO.selftests.push({name: "plain: no catalogue names or check IDs outside prompts", run: function () {
    var bad = /\bCWE\b|\bASVS\b|\bSigma\b|\b[A-Z]{2,5}-\d{3}\b/;
    var walker = document.createTreeWalker(document.getElementById("path-plain"), NodeFilter.SHOW_TEXT, null);
    while (walker.nextNode()) {
      var node = walker.currentNode;
      if (node.parentElement && node.parentElement.closest("code")) continue;
      if (bad.test(node.nodeValue)) return false;
    }
    return true;
  }});
})();
