/* Plain Checked: every check by area, marked fine, problem or couldn't check, each couldn't-check with its
   reason, then what the audit can't tell you. Checks that do not apply are counted, not listed. */
(function () {
  "use strict";
  var SO = window.SO, V = SO.V, vx = SO.vx, C = V.checked;

  function lede() {
    var node = SO.el("p", "vx-lede");
    node.id = "checked-lede";
    C.lede.forEach(function (part, i) {
      if (i) node.appendChild(document.createTextNode(" "));
      node.appendChild(SO.el("span", null, part.text));
    });
    return node;
  }

  function counts() {
    var strip = SO.el("div", "vx-counts vx-panel");
    strip.id = "checked-counts";
    C.counts.forEach(function (row) {
      var cell = SO.el("div", "vx-count");
      cell.setAttribute("data-outcome", row.outcome);
      SO.add(cell, SO.el("span", "vx-label", row.label), SO.el("span", "vx-count-n", row.count),
              vx.ticks(row.count, V.counts.checks, false));
      strip.appendChild(cell);
    });
    return strip;
  }

  function area(row) {
    var card = SO.el("section", "vx-area vx-panel");
    card.setAttribute("data-area", row.area);
    var head = SO.el("div", "vx-area-head");
    SO.add(head, SO.el("h2", "vx-area-name", row.name), SO.el("span", "vx-label", SO.plural(row.checks.length, "check")));
    /* One mark per check: filled for a problem, grey for couldn't check, faint for the rest. */
    var marks = SO.el("span", "vx-ticks vx-ticks-each");
    marks.setAttribute("aria-hidden", "true");
    row.checks.forEach(function (check) { marks.appendChild(SO.el("i", "is-" + check.outcome)); });
    var list = SO.el("ul", "vx-checks");
    row.checks.forEach(function (check) {
      if (check.outcome === "not_applicable") return;
      var item = SO.el("li", "vx-check");
      item.setAttribute("data-outcome", check.outcome);
      SO.add(item, SO.el("span", "vx-tag vx-tag-" + check.outcome, C.tags[check.outcome]),
              SO.el("span", "vx-check-text", check.text));
      list.appendChild(item);
    });
    SO.add(card, head, marks, list);
    if (row.counts.not_applicable) {
      card.appendChild(SO.el("p", "vx-area-na vx-label", C.tags.not_applicable + ": " + row.counts.not_applicable));
    }
    if (SO.hooks.glossify) SO.hooks.glossify(list);
    return card;
  }

  SO.register(function plainChecked() {
    var page = document.getElementById("view-plain-checked");
    var head = SO.el("div", "vx-page-head");
    var title = SO.el("h1", "vx-page-title", C.headline);
    title.id = "checked-headline";
    SO.add(head, SO.el("p", "vx-label", "Checked"), title, C.lede.length ? lede() : null);
    var grid = SO.el("div", "vx-areas");
    V.coverage.forEach(function (row) { grid.appendChild(area(row)); });
    var limits = SO.el("section", "vx-limits-box");
    limits.id = "checked-limits";
    limits.setAttribute("aria-labelledby", "checked-limits-title");
    var limitsTitle = SO.el("h2", "vx-label", "What this audit can't tell you");
    limitsTitle.id = "checked-limits-title";
    var list = SO.el("ul", "vx-limits");
    C.limits.forEach(function (text) { list.appendChild(SO.el("li", null, text)); });
    SO.add(limits, limitsTitle, list);
    SO.add(page, head, counts(), grid, limits);
  });

  SO.selftests.push(
    {name: "plain checked: a row per check that applies", run: function () {
      var rows = document.querySelectorAll("#view-plain-checked .vx-check").length;
      var areas = document.querySelectorAll("#view-plain-checked .vx-area").length;
      return rows === V.counts.checks - V.counts.outcomes.not_applicable && areas === V.coverage.length;
    }},
    {name: "plain checked: counts match the view model", run: function () {
      var cells = document.querySelectorAll("#checked-counts .vx-count");
      if (cells.length !== C.counts.length) return false;
      for (var i = 0; i < cells.length; i++) {
        if (cells[i].getAttribute("data-outcome") !== C.counts[i].outcome) return false;
        if (cells[i].querySelector(".vx-count-n").textContent !== String(C.counts[i].count)) return false;
      }
      return true;
    }}
  );
})();
