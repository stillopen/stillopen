/* Plain Home: the headline, what could happen, what this run did not cover, the urgency counts, and the problems
   to fix first. */
(function () {
  "use strict";
  var SO = window.SO, R = SO.R, V = SO.V, vx = SO.vx, P = V.plain;

  function lede() {
    var node = SO.el("p", "vx-lede");
    node.id = "plain-lede";
    P.lede.forEach(function (part, i) {
      if (i) node.appendChild(document.createTextNode(" "));
      node.appendChild(SO.el("span", part.hot ? "vx-hot" : null, part.text));
    });
    return node;
  }

  /* What this run could not see, right under the headline it qualifies. */
  function gaps() {
    if (!P.not_covered.length) return null;
    var box = SO.el("div", "vx-gaps");
    box.id = "plain-gaps";
    var title = SO.el("p", "vx-label", "Not covered this time");
    title.id = "plain-gaps-title";
    var list = SO.el("ul", "vx-limits");
    list.setAttribute("aria-labelledby", "plain-gaps-title");
    P.not_covered.forEach(function (item) {
      var row = SO.el("li", null, item.text);
      row.setAttribute("data-kind", item.kind);
      if (item.details && item.details.length) {   /* the routes left out, a few by name with their reasons */
        var named = SO.el("ul", "vx-gap-details");
        item.details.forEach(function (text) { named.appendChild(SO.el("li", "vx-mono", text)); });
        row.appendChild(named);
      }
      list.appendChild(row);
    });
    SO.add(box, title, list);
    return box;
  }

  function hero() {
    var node = SO.el("div", "vx-hero");
    var headline = SO.el("h1", "vx-headline", P.headline);
    headline.id = "plain-headline";
    var actions = SO.el("div", "vx-hero-actions");
    if (P.urgent.length) {
      var all = vx.copy(P.copy_label, SO.fixMessage(P.urgent.map(SO.problemById)), "vx-btn-solid");
      all.id = "plain-copy-all";
      SO.add(actions, all, vx.link("See all problems \u2192", "#plain/all"));
    } else {
      actions.appendChild(vx.link("See what we checked \u2192", "#plain/checked"));
    }
    SO.add(node, SO.el("p", "vx-label", "Your audit \u00b7 " + SO.localTime(R.run.generated_at, false)),
            headline, lede(), gaps(), actions);
    return node;
  }

  function first() {
    var section = SO.el("section", "vx-do-first");     /* not vx-first: the log hunt's panel styles that */
    section.id = "plain-first";
    section.setAttribute("aria-labelledby", "plain-first-title");
    var head = SO.el("div", "vx-section-head");
    var title = SO.el("h2", "vx-label", "Do these first");
    title.id = "plain-first-title";
    SO.add(head, title, P.more ? SO.el("span", "vx-label", P.first.length + " of " + P.urgent.length) : null);
    var cards = SO.el("div", "vx-cards");
    P.first.forEach(function (id, i) { cards.appendChild(SO.plainCard(id, i + 1, "home")); });
    SO.add(section, head, cards);
    if (!P.more) return section;

    var rest = SO.el("div", "vx-cards vx-more-cards");
    rest.id = "plain-more-cards";
    rest.hidden = true;
    P.urgent.slice(P.first.length).forEach(function (id, i) {
      rest.appendChild(SO.plainCard(id, P.first.length + i + 1, "home"));
    });
    var more = vx.button(P.more, "vx-btn-more");
    more.id = "plain-more";
    more.setAttribute("aria-controls", "plain-more-cards");
    more.setAttribute("aria-expanded", "false");
    more.addEventListener("click", function () {
      rest.hidden = false;
      more.setAttribute("aria-expanded", "true");
      more.hidden = true;
      var next = rest.querySelector(".vx-card-title");
      if (next) next.focus();
    });
    SO.add(section, rest, more);
    return section;
  }

  SO.register(function plainHome() {
    var page = document.getElementById("view-plain-home");
    SO.add(page, hero(), SO.plainCounts(), P.urgent.length ? first() : null);
  });

  SO.selftests.push(
    {name: "plain home: the first cards keep their own layout", run: function () {
      var section = document.getElementById("plain-first");      /* found in review: another page's grid */
      return !section || getComputedStyle(section).display === "block";
    }},
    {name: "plain home: counts match the view model", run: function () {
      var cells = document.querySelectorAll("#plain-counts .vx-count");
      if (cells.length !== P.counts.length) return false;
      for (var i = 0; i < cells.length; i++) {
        if (cells[i].getAttribute("data-severity") !== P.counts[i].severity) return false;
        if (cells[i].querySelector(".vx-count-n").textContent !== String(P.counts[i].count)) return false;
      }
      return true;
    }},
    {name: "plain home: no reassurance while a critical or high problem exists", run: function () {
      /* Nor while any problem has signs in the logs. */
      var serious = R.findings.some(function (f) {
        return f.severity === "critical" || f.severity === "high" || !!(f.hunt && f.hunt.status === "signs");
      });
      var said = document.getElementById("plain-headline").textContent;
      return !(serious && /nothing urgent/i.test(said));
    }},
    {name: "plain home: what was not covered sits beside the headline", run: function () {
      var box = document.getElementById("plain-gaps");
      if (!P.not_covered.length) return box === null;
      var items = box ? box.querySelectorAll(".vx-limits > li") : [];
      if (items.length !== P.not_covered.length) return false;
      for (var i = 0; i < items.length; i++) {
        if (items[i].firstChild.nodeValue !== SO.shown(P.not_covered[i].text)) return false;
        if (items[i].querySelectorAll(".vx-gap-details li").length !== (P.not_covered[i].details || []).length) return false;
      }
      return box.previousElementSibling === document.getElementById("plain-lede") &&
        box.parentNode === document.getElementById("plain-headline").parentNode;
    }},
    {name: "plain home: the first cards, in order", run: function () {
      var shown = document.querySelectorAll("#plain-first > .vx-cards:not(.vx-more-cards) > .vx-card");
      var ids = [];
      for (var i = 0; i < shown.length; i++) ids.push(shown[i].getAttribute("data-id"));
      var rest = document.querySelectorAll("#plain-more-cards > .vx-card").length;
      return ids.join(" ") === P.first.join(" ") && rest === P.urgent.length - P.first.length;
    }}
  );
})();
