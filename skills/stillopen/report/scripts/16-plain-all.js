/* Plain All problems: every problem as a card, grouped by urgency, with a filter by area in plain names. */
(function () {
  "use strict";
  var SO = window.SO, V = SO.V, vx = SO.vx;

  SO.register(function plainAll() {
    var page = document.getElementById("view-plain-all");
    var head = SO.el("div", "vx-page-head");
    var title = SO.el("h1", "vx-page-title", V.door.headline);
    title.id = "all-headline";
    SO.add(head, SO.el("p", "vx-label", "All problems"), title);
    page.appendChild(head);
    if (!SO.problems.length) {
      page.appendChild(vx.link("See what we checked \u2192", "#plain/checked"));
      return;
    }

    var cards = [], groups = [], chips = [];
    var showing = SO.el("p", "vx-label vx-showing");
    showing.id = "plain-showing";
    showing.setAttribute("aria-live", "polite");

    function apply(area) {
      chips.forEach(function (chip) { chip.setAttribute("aria-pressed", String(chip.getAttribute("data-area") === area)); });
      var shown = 0;
      cards.forEach(function (item) {
        item.node.hidden = area !== "" && item.area !== area;
        if (!item.node.hidden) shown += 1;
      });
      groups.forEach(function (group) {
        var visible = group.cards.filter(function (item) { return !item.node.hidden; }).length;
        group.node.hidden = visible === 0;
        group.count.textContent = String(visible);
      });
      showing.textContent = "Showing " + shown + " of " + cards.length;
    }

    function chip(area, name, count) {
      var button = SO.el("button", "vx-chip-btn");
      button.type = "button";
      button.setAttribute("data-area", area);
      button.setAttribute("aria-pressed", String(area === ""));
      SO.add(button, SO.el("span", null, name), SO.el("span", "vx-chip-n", count));
      button.addEventListener("click", function () { apply(area); });
      chips.push(button);
      return button;
    }

    var filter = SO.el("div", "vx-filter");
    filter.id = "plain-filter";
    filter.setAttribute("role", "group");
    filter.setAttribute("aria-label", "Show the problems in one area");
    filter.appendChild(chip("", "All areas", SO.problems.length));
    V.counts.areas.forEach(function (row) { filter.appendChild(chip(row.area, row.name, row.count)); });

    var list = SO.el("div", "vx-groups");
    V.counts.severity.forEach(function (row) {
      if (!row.count) return;
      var section = SO.el("section", "vx-group");
      section.setAttribute("data-severity", row.severity);
      section.setAttribute("aria-labelledby", "all-group-" + row.severity);
      var label = SO.el("h2", "vx-label", row.label);
      label.id = "all-group-" + row.severity;
      var count = SO.el("span", "vx-label vx-group-count", row.count);
      var groupHead = SO.el("div", "vx-section-head");
      SO.add(groupHead, label, count);
      var box = SO.el("div", "vx-cards");
      var group = {node: section, count: count, cards: []};
      SO.problems.forEach(function (problem) {
        if (SO.sev(problem.f.severity) !== row.severity) return;
        var item = {node: SO.plainCard(problem.f.id, problem.n, "all"), area: problem.f.category};
        cards.push(item);
        group.cards.push(item);
        box.appendChild(item.node);
      });
      SO.add(section, groupHead, box);
      groups.push(group);
      list.appendChild(section);
    });

    SO.add(page, filter, showing, list);
    apply("");
  });

  SO.selftests.push(
    {name: "plain all: one card per problem", run: function () {
      return document.querySelectorAll("#view-plain-all .vx-card").length === SO.problems.length;
    }},
    {name: "plain all: the area filter", run: function () {
      if (!V.counts.areas.length) return true;
      /* Pick the last area: the cards, each group's count, the line under the filter and the pressed chip must
         all follow it, then all come back with All areas. */
      var row = V.counts.areas[V.counts.areas.length - 1], total = SO.problems.length;
      function state(area, expected) {
        var groups = document.querySelectorAll("#view-plain-all .vx-group:not([hidden])"), counted = 0;
        for (var i = 0; i < groups.length; i++) counted += Number(groups[i].querySelector(".vx-group-count").textContent);
        return document.querySelectorAll("#view-plain-all .vx-card:not([hidden])").length === expected &&
          counted === expected && groups.length > 0 &&
          document.getElementById("plain-showing").textContent === "Showing " + expected + " of " + total &&
          document.querySelector('#plain-filter [aria-pressed="true"]').getAttribute("data-area") === area;
      }
      document.querySelector('#plain-filter [data-area="' + row.area + '"]').click();
      var one = state(row.area, row.count);
      document.querySelector('#plain-filter [data-area=""]').click();
      return one && state("", total);
    }}
  );
})();
