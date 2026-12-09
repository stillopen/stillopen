/* Accessibility checks the report runs on itself (#selftest): names, words with red, one heading per page, and
   where focus goes. */
(function () {
  "use strict";
  var SO = window.SO;
  var PAGES = ["door", "view-plain-home", "view-plain-all", "view-plain-checked", "view-overview", "view-findings",
               "view-logs", "view-checks", "view-explorer", "view-rules"];

  function accessibleName(node) {
    return (node.getAttribute("aria-label") || node.textContent || "").replace(/ +/g, " ").trim();
  }
  function restore(before) { SO.showView(before && before.path === "security" ? before.page : null); }

  SO.selftests.push(
    {name: "a11y: every control has a name", run: function () {
      var controls = document.querySelectorAll("button, a[href], select, input");
      for (var i = 0; i < controls.length; i++) {
        if (!accessibleName(controls[i])) return false;
      }
      return controls.length > 0;
    }},
    {name: "a11y: red always comes with words", run: function () {
      var hot = document.querySelectorAll(".vx-hot, .vx-sev-critical, .vx-tag-hot");
      for (var i = 0; i < hot.length; i++) {
        if (!hot[i].textContent.trim()) return false;
      }
      return true;
    }},
    {name: "a11y: each page has one heading", run: function () {
      return PAGES.every(function (id) { return document.getElementById(id).querySelectorAll("h1").length === 1; });
    }},
    {name: "a11y: moving to a page moves focus to its heading", run: function () {
      /* Through the real router: a new hash, then the hashchange the browser would send. */
      var hash = window.location.hash;
      history.replaceState(null, "", "#security/rules");
      window.dispatchEvent(new HashChangeEvent("hashchange"));
      var active = document.activeElement;
      var ok = !!active && active.tagName === "H1" && document.getElementById("view-rules").contains(active);
      history.replaceState(null, "", hash);
      SO.shell.route(hash);
      return ok;
    }},
    {name: "a11y: focus on a heading does not scroll the page", run: function () {
      window.scrollTo(0, 300);
      var at = window.pageYOffset;
      SO.shell.focusPage();
      var kept = window.pageYOffset === at;
      window.scrollTo(0, 0);
      return at > 0 && kept;
    }},
    {name: "a11y: the skip link reaches the page", run: function () {
      if (document.activeElement && document.activeElement.blur) document.activeElement.blur();
      document.getElementById("skip").click();
      var active = document.activeElement;
      return !!active && active.tagName === "H1" && active.getClientRects().length > 0;
    }}
  );
})();
