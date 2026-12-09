/* Boot: run every module, then route. Print needs no script: the print styles (90-print.css) do it all.
   The shell (05-shell.js) decides what shows: the door, the plain path or the security path. Security pages are
   #security/<page>[/<item>][?filters]. Older links still work: #problem-N and #all open Findings, #logs and
   #log-RULE open Log hunt, #explorer opens the explorer, and #selftest runs the report's own checks and writes the
   results to the page. */
(function () {
  "use strict";
  var SO = window.SO, R = SO.R;

  SO.renderers.forEach(function (render) { render(); });

  var foot = document.getElementById("foot");
  SO.add(foot, SO.el("span", null, R.tool + " " + R.version + " \u00b7 findings schema " + R.schema_version),
          SO.el("span", null, "Generated " + SO.localTime(R.run.generated_at, true)));

  function runSelftests() {
    var results = {};
    SO.selftests.forEach(function (test) {
      try { results[test.name] = test.run() ? "pass" : "fail"; } catch (e) { results[test.name] = "error"; }
    });
    var out = SO.el("pre", "sr-only", JSON.stringify(results));
    out.id = "selftest";
    document.body.appendChild(out);
  }

  var last = null;
  function route() {
    var target = SO.shell.route(window.location.hash);
    if (target.path === "plain" && SO.hooks.plainPage) SO.hooks.plainPage(target.page);
    if (target.path === "security" && SO.hooks.securityPage) SO.hooks.securityPage(target);
    /* After the first route, moving to another page puts focus on its heading. */
    if (last !== null && (last.path !== target.path || last.page !== target.page)) SO.shell.focusPage();
    last = {path: target.path, page: target.page};
    if (target.legacy === "selftest") runSelftests();
  }
  window.addEventListener("hashchange", route);
  route();
})();
