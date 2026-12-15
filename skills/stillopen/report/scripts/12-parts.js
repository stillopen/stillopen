/* Parts the dashboard pages share: buttons, copy buttons, links and tick bars. Text nodes only, as everywhere. */
(function () {
  "use strict";
  var SO = window.SO;
  var vx = SO.vx = {};

  /* Several fixes as one numbered message to paste into Claude. items: {n, f}. */
  SO.fixMessage = function (items) {
    var lines = ["Please fix these security problems in my project one at a time, and tell me what you changed:"];
    items.forEach(function (item, i) { lines.push((i + 1) + ". " + item.f.fix_prompt); });
    lines.push("When you are done, run stillopen again to confirm they are fixed.");
    return lines.join("\n");
  };

  vx.button = function (text, cls) {
    var button = SO.el("button", "vx-btn" + (cls ? " " + cls : ""));
    button.type = "button";
    button.appendChild(SO.el("span", null, text));
    return button;
  };

  /* A button that copies text to paste into Claude. SO.copy shows "Copied" in its last child, then the label. */
  vx.copy = function (label, text, cls) {
    var button = vx.button(label, cls);
    button.dataset.label = label;
    button.dataset.copy = SO.shown(text);
    button.addEventListener("click", function (event) {
      event.stopPropagation();
      SO.copy(button.dataset.copy, button);
    });
    return button;
  };

  vx.link = function (text, href, cls) {
    var link = SO.el("a", "vx-link" + (cls ? " " + cls : ""), text);
    link.href = href;
    return link;
  };

  /* A row of ticks lit in proportion to count out of total; one is lit for any count above zero. Decoration
     only: the number it stands for is always shown beside it as text. */
  vx.ticks = function (count, total, hot, size) {
    size = size || 32;
    var lit = count > 0 && total > 0 ? Math.min(size, Math.max(1, Math.round(size * count / total))) : 0;
    var bar = SO.el("span", "vx-ticks" + (hot ? " is-hot" : ""));
    bar.setAttribute("aria-hidden", "true");
    for (var i = 0; i < size; i++) bar.appendChild(SO.el("i", i < lit ? "on" : null));
    return bar;
  };

  vx.pad = function (n) { return n < 10 ? "0" + n : String(n); };

  /* A short local date and time for dense rows: "2 Dec, 09:00". */
  vx.when = function (iso) {
    var date = new Date(iso);
    if (!iso || isNaN(date.getTime())) return "";
    return date.toLocaleString(undefined, {day: "numeric", month: "short", hour: "2-digit", minute: "2-digit",
                                           hour12: false});
  };

  /* The numbers behind a chart, as a table only screen readers see. */
  vx.srTable = function (caption, head, rows) {
    var table = SO.el("table", "sr-only");
    table.appendChild(SO.el("caption", null, caption));
    var top = SO.el("tr");
    head.forEach(function (name) { top.appendChild(SO.el("th", null, name)); });
    table.appendChild(SO.add(SO.el("thead"), top));
    var body = SO.el("tbody");
    rows.forEach(function (row) {
      var tr = SO.el("tr");
      row.forEach(function (cell) { tr.appendChild(SO.el("td", null, cell)); });
      body.appendChild(tr);
    });
    table.appendChild(body);
    return table;
  };

  /* One bar of ticks split between parts, in proportion: rows are {count, cls}. Each part with a count gets at least
     one tick when there is room, and the ticks always add up to size (largest remainder). */
  vx.stack = function (rows, size) {
    var total = rows.reduce(function (sum, row) { return sum + row.count; }, 0);
    var parts = rows.filter(function (row) { return row.count > 0; }).length;
    /* Each part with a count takes one tick first, so a single critical among hundreds still shows. */
    var first = total && parts <= size ? 1 : 0;
    var room = total ? size - first * parts : 0;
    var shares = rows.map(function (row, i) {
      var exact = total ? room * row.count / total : 0;
      return {i: i, n: (row.count > 0 ? first : 0) + Math.floor(exact), rest: exact - Math.floor(exact)};
    });
    var left = total ? size - shares.reduce(function (sum, share) { return sum + share.n; }, 0) : 0;
    shares.slice().sort(function (a, b) { return b.rest - a.rest || a.i - b.i; }).forEach(function (share) {
      if (left > 0 && share.rest > 0) { share.n += 1; left -= 1; }
    });
    var bar = SO.el("span", "vx-ticks vx-stack");
    bar.setAttribute("aria-hidden", "true");
    shares.forEach(function (share) {
      for (var k = 0; k < share.n; k++) bar.appendChild(SO.el("i", rows[share.i].cls));
    });
    for (var k = bar.childNodes.length; k < size; k++) bar.appendChild(SO.el("i"));
    return bar;
  };

  /* Columns over time, each split by level from the bottom up. buckets: {total, levels}; order: the levels, most
     severe first; cls(level) names a level's class. */
  vx.columns = function (buckets, order, cls) {
    var max = buckets.reduce(function (top, bucket) { return Math.max(top, bucket.total); }, 0);
    var box = SO.el("div", "vx-cols");
    box.setAttribute("aria-hidden", "true");
    buckets.forEach(function (bucket) {
      var col = SO.el("span", "vx-col");
      order.forEach(function (level) {
        var count = bucket.levels[level] || 0;
        if (!count) return;
        var part = SO.el("i", cls(level));
        part.style.height = (100 * count / max) + "%";
        col.appendChild(part);
      });
      box.appendChild(col);
    });
    return box;
  };

  /* Horizontal bars that link somewhere: rows are {label, count, href}. */
  vx.hbars = function (rows) {
    var max = rows.reduce(function (top, row) { return Math.max(top, row.count); }, 0);
    var box = SO.el("div", "vx-hbars");
    rows.forEach(function (row) {
      var link = SO.el("a", "vx-hbar");
      link.href = row.href;
      var track = SO.el("span", "vx-hbar-track");
      var fill = SO.el("i");
      fill.style.width = (max ? 100 * row.count / max : 0) + "%";
      track.appendChild(fill);
      SO.add(link, SO.el("span", "vx-hbar-label", row.label), track, SO.el("span", "vx-n", row.count));
      box.appendChild(link);
    });
    return box;
  };

  SO.selftests.push({name: "parts: every part of a stack shows", run: function () {
    var bar = vx.stack([{count: 1, cls: "one"}, {count: 200, cls: "many"}], 60);
    return bar.querySelectorAll("i.one").length === 1 && bar.querySelectorAll("i").length === 60;
  }});
})();
