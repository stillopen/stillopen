/* The security path's frame: the sidebar, the hook the router calls for each security page, and the parts its
   pages share (severity tags, links to findings). Pages register what to do with their argument and filters in
   SO.secRoutes, keyed by page. */
(function () {
  "use strict";
  var SO = window.SO, V = SO.V;
  var COUNTS = {findings: V.counts.findings, logs: V.hunt.hunted ? V.hunt.hits : null, checks: V.counts.checks,
                rules: V.hunt.hunted ? V.rules.length : null};
  SO.secRoutes = {};

  /* The query part of a security link, as an object: "sev=high&q=x" gives {sev: "high", q: "x"}. */
  SO.params = function (query) {
    var out = {};
    (query || "").split("&").forEach(function (pair) {
      if (!pair) return;
      var at = pair.indexOf("="), key = at < 0 ? pair : pair.slice(0, at), value = at < 0 ? "" : pair.slice(at + 1);
      try { out[decodeURIComponent(key)] = decodeURIComponent(value.replace(/\+/g, " ")); } catch (e) { /* skip */ }
    });
    return out;
  };
  SO.query = function (params) {
    return Object.keys(params).filter(function (key) { return params[key] !== "" && params[key] !== undefined; })
      .map(function (key) { return encodeURIComponent(key) + "=" + encodeURIComponent(params[key]); }).join("&");
  };

  SO.findingHref = function (id) { return "#security/findings/" + encodeURIComponent(id); };

  /* A trace step's kind in words, and when it happened if it was a timed event (a live test). */
  SO.STEP_KINDS = {entry: {label: "Entry point"}, setting: {label: "Provider setting"}, flaw: {label: "Flaw"},
                    missing: {label: "Missing control"}, request: {label: "Live test"}, impact: {label: "Impact"},
                    note: {label: "Note"}};
  SO.timing = function (step) {
    var event = step.event ? SO.events[step.event] : null;
    if (!event) return null;
    return SO.clock(event.at) + (event.duration_ms !== null ? ", " + event.duration_ms + " ms" : "");
  };
  SO.sevTag = function (severity) {
    var key = SO.sev(severity);
    return SO.el("span", "vx-sev vx-sev-" + key, SO.SEV_NAME[key]);
  };

  SO.register(function sidebar() {
    var nav = document.getElementById("sec-nav");
    nav.appendChild(SO.el("p", "vx-label vx-side-label", "Security"));
    SO.views.forEach(function (view) {
      if (view.legacy) return;
      var link = SO.el("a");
      link.href = view.id === "overview" ? "#security" : "#security/" + view.id;
      link.setAttribute("data-page", view.id);
      link.appendChild(SO.el("span", null, view.label));
      if (COUNTS[view.id] !== undefined && COUNTS[view.id] !== null) {
        link.appendChild(SO.el("span", "vx-side-n", COUNTS[view.id]));
      }
      nav.appendChild(link);
    });
  });

  /* Called by the router for every security route. */
  var shown = null;
  SO.hooks.securityPage = function (target) {
    var links = document.querySelectorAll("#sec-nav a");
    for (var i = 0; i < links.length; i++) {
      if (links[i].getAttribute("data-page") === target.page) links[i].setAttribute("aria-current", "page");
      else links[i].removeAttribute("aria-current");
    }
    if (shown !== null && shown !== target.page) window.scrollTo(0, 0);
    shown = target.page;
    var route = SO.secRoutes[target.page];
    if (route) route(target.arg || "", SO.params(target.query));
  };

  SO.selftests.push({name: "security: the pages use the window's width", run: function () {
    var page = document.getElementById("view-overview"), before = SO.shell.current;
    SO.showView("overview");
    var room = window.innerWidth - document.getElementById("sec-nav").getBoundingClientRect().width;
    var wide = page.getBoundingClientRect().width >= room - 24;
    SO.showView(before && before.path === "security" ? before.page : null);
    return wide;
  }});

  SO.selftests.push({name: "security: the sidebar marks one page", run: function () {
    var before = SO.shell.current;
    SO.hooks.securityPage({path: "security", page: "rules", arg: "", query: ""});
    var marked = document.querySelectorAll('#sec-nav a[aria-current="page"]');
    var ok = marked.length === 1 && marked[0].getAttribute("data-page") === "rules";
    if (before && before.path === "security") SO.hooks.securityPage(before);
    return ok;
  }});
})();
