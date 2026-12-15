/* Shell: the door, the top bar, the two paths and the router.
   The door asks who is reading. "plain" leads to what to fix in everyday words; "security" leads to the full
   evidence. The choice is kept in local storage; if storage is blocked the door simply shows each time.
   Routes: #plain, #plain/all, #plain/checked, #security, #security/explorer, #door. The older links
   (#problem-N, #all, #logs, #log-RULE, #explorer, #selftest) all belong to the security path. */
(function () {
  "use strict";
  var SO = window.SO, R = SO.R, V = SO.V;
  var KEY = "stillopen-view";
  var PLAIN = ["home", "all", "checked"];
  var SECURITY = ["overview", "findings", "logs", "checks", "explorer", "rules"];
  var shell = SO.shell = {current: null};

  function load() { try { return window.localStorage.getItem(KEY); } catch (e) { return null; } }
  function save(path) { try { window.localStorage.setItem(KEY, path); } catch (e) { /* storage blocked */ } }
  shell.choice = function () { var value = load(); return value === "plain" || value === "security" ? value : null; };

  function decode(text) { try { return decodeURIComponent(text); } catch (e) { return ""; } }

  /* Where a hash leads: {path: "plain" | "security" | null for the door, page, arg, query, legacy}; null when it
     says nothing. Security pages take an argument and a query: #security/findings/<id>?sev=high. */
  shell.parse = function (hash) {
    hash = (hash || "").replace(/^#/, "");
    if (!hash) return null;
    var query = "", at = hash.indexOf("?");
    if (at >= 0) { query = hash.slice(at + 1); hash = hash.slice(0, at); }
    var parts = hash.split("/");
    if (parts[0] === "door") return {path: null, page: null};
    if (parts[0] === "plain") return {path: "plain", page: PLAIN.indexOf(parts[1]) >= 0 ? parts[1] : "home"};
    if (parts[0] === "security") {
      var known = SECURITY.indexOf(parts[1]) >= 0;
      return {path: "security", page: known ? parts[1] : "overview", arg: known ? decode(parts.slice(2).join("/")) : "",
              query: query};
    }
    if (hash === "explorer") return {path: "security", page: "explorer", arg: "", query: "", legacy: hash};
    if (hash === "selftest") return {path: "security", page: "overview", arg: "", query: "", legacy: hash};
    var number = /^problem-(\d+)$/.exec(hash);
    if (number || hash === "all") {
      var found = number ? R.findings[Number(number[1]) - 1] : null;
      return {path: "security", page: "findings", arg: found ? found.id : "", query: "", legacy: hash};
    }
    if (hash === "logs" || hash.indexOf("log-") === 0) {
      return {path: "security", page: "logs", arg: hash === "logs" ? "" : decode(hash.slice(4)), query: "", legacy: hash};
    }
    return null;
  };

  /* The address a security target lives at: #security[/<page>][/<item>][?query]. */
  shell.canonical = function (target) {
    return "#security" + (target.page !== "overview" ? "/" + target.page : "") +
      (target.arg ? "/" + encodeURIComponent(target.arg) : "") + (target.query ? "?" + target.query : "");
  };

  shell.route = function (hash) {
    var target = shell.parse(hash);
    /* An old link settles on its new address, so the address bar, a bookmark or a shared link shows it. */
    if (target && target.legacy && target.legacy !== "selftest" && history.replaceState) {
      history.replaceState(null, "", shell.canonical(target));
    }
    if (!target) {
      var saved = shell.choice();
      target = saved === "plain" ? {path: "plain", page: "home"} :
        saved === "security" ? {path: "security", page: "overview", arg: "", query: ""} : {path: null, page: null};
    }
    show(target);
    return target;
  };

  function show(target) {
    var moved = shell.current !== null && shell.current.path !== target.path;
    shell.current = target;
    document.getElementById("door").hidden = target.path !== null;
    document.getElementById("topbar").hidden = target.path === null;
    document.getElementById("path-plain").hidden = target.path !== "plain";
    document.getElementById("path-security").hidden = target.path !== "security";
    document.getElementById("foot").hidden = target.path === null;
    PLAIN.forEach(function (page) {
      document.getElementById("view-plain-" + page).hidden = !(target.path === "plain" && target.page === page);
    });
    /* Off the security path its views are hidden too, so only one main landmark is ever shown. */
    SO.showView(target.path === "security" ? target.page : null);
    var buttons = document.querySelectorAll("#topbar [data-path]");
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].setAttribute("aria-pressed", String(buttons[i].getAttribute("data-path") === target.path));
    }
    document.documentElement.setAttribute("data-path", target.path || "door");
    /* A new path opens at its top; an old deep link then scrolls to what it names. */
    if (moved) window.scrollTo(0, 0);
  }

  /* Go to a hash. From the door the step replaces the door in the history, so Back leaves the report rather
     than landing on an empty hash that would route straight back to the saved choice. */
  shell.go = function (hash, replace) {
    if (window.location.hash === hash) show(shell.parse(hash));
    else if (replace) window.location.replace(hash);
    else window.location.hash = hash;
  };

  /* Put focus on the heading of what shows, so keyboard and screen reader users land in the page itself. */
  shell.focusPage = function () {
    var headings = document.querySelectorAll("h1");
    for (var i = 0; i < headings.length; i++) {
      if (headings[i].getClientRects().length) {
        headings[i].tabIndex = -1;
        /* Without scrolling: a route may just have scrolled to what it opened (a rule's events). */
        headings[i].focus({preventScroll: true});
        return headings[i];
      }
    }
    return null;
  };

  /* Pick a path: remember it and go to its first page. */
  shell.pick = function (path) {
    save(path);
    shell.go(path === "plain" ? "#plain" : "#security", shell.current === null || shell.current.path === null);
  };

  function choiceCard(path, label, title, text, go) {
    var card = SO.el("button", "vx-door-choice vx-panel");
    card.type = "button";
    card.setAttribute("data-path", path);
    SO.add(card, SO.el("span", "vx-label", label), SO.el("span", "vx-door-title", title), SO.el("span", "vx-door-text", text),
            SO.el("span", "vx-door-go", go + " \u2192"));
    card.addEventListener("click", function () { shell.pick(path); });
    return card;
  }

  function logo() {
    var mark = SO.el("span", "vx-mark");
    SO.add(mark, SO.el("i"), SO.el("span", null, "STILLOPEN"));
    return mark;
  }

  SO.register(function door() {
    var node = document.getElementById("door");
    var inner = SO.el("div", "vx-door-inner");
    var title = SO.el("h1", "vx-door-headline", V.door.headline);
    title.id = "door-title";
    var two = SO.el("div", "vx-door-two");
    SO.add(two,
      choiceCard("plain", "Plain view", "I don't know cyber security",
                 "What is wrong, in everyday words, what could happen, and exactly what to tell Claude to fix it.",
                 "Show me what to fix"),
      choiceCard("security", "Security view", "I know cyber security",
                 "Every finding with its trace, CWE and ASVS, the log hunt and its Sigma rules, coverage, and the " +
                 "evidence explorer.", "Show me the evidence"));
    /* An app name too long for the headline is shown on its own above it. */
    SO.add(inner, logo(), V.door.app ? SO.el("p", "vx-chip vx-door-app", V.door.app) : null, title,
            SO.el("p", "vx-door-sub", V.door.sub), two,
            SO.el("p", "vx-door-note", "Remembered on this computer. Switch any time from the top bar."));
    node.appendChild(inner);
  });

  function segmented(label, options) {
    var group = SO.el("div", "vx-seg");
    group.setAttribute("role", "group");
    group.setAttribute("aria-label", label);
    options.forEach(function (option) {
      var button = SO.el("button", null, option.text);
      button.type = "button";
      if (option.path) button.setAttribute("data-path", option.path);
      if (option.theme) button.setAttribute("data-theme-choice", option.theme);
      button.addEventListener("click", option.click);
      group.appendChild(button);
    });
    return group;
  }

  function markTheme() {
    var now = document.documentElement.getAttribute("data-theme");
    var buttons = document.querySelectorAll("[data-theme-choice]");
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].setAttribute("aria-pressed", String(buttons[i].getAttribute("data-theme-choice") === now));
    }
  }

  SO.register(function skipLink() {
    document.getElementById("skip").addEventListener("click", function () { shell.focusPage(); });
  });

  SO.register(function topbar() {
    /* On paper the top bar is gone, so each printed page names the report, the app and the date. */
    document.getElementById("print-head").textContent = SO.shown(["stillopen", R.run.app_name,
      SO.localTime(R.run.generated_at, false)].join(" / "));
    var bar = document.getElementById("topbar");
    var left = SO.el("div", "vx-bar-left");
    SO.add(left, logo(), SO.el("span", "vx-chip", R.run.app_name),
            SO.el("span", "vx-chip vx-dim", SO.localTime(R.run.generated_at, false)));
    var right = SO.el("div", "vx-bar-right");
    var print = SO.el("button", "vx-chip vx-button", "Print");
    print.type = "button";
    print.addEventListener("click", function () { window.print(); });
    SO.add(right,
      segmented("View", [{text: "Plain", path: "plain", click: function () { shell.pick("plain"); }},
                         {text: "Security", path: "security", click: function () { shell.pick("security"); }}]),
      segmented("Theme", [{text: "Dark", theme: "dark", click: function () { SO.setTheme("dark", true); markTheme(); }},
                          {text: "Light", theme: "light", click: function () { SO.setTheme("light", true); markTheme(); }}]),
      print);
    SO.add(bar, left, right);
    markTheme();
  });

  SO.selftests.push(
    {name: "door: headline and both choices", run: function () {
      return document.getElementById("door-title").textContent === SO.shown(V.door.headline) &&
        document.querySelectorAll(".vx-door-choice").length === 2;
    }},
    {name: "shell: a pick is remembered", run: function () {
      /* Drives pick() itself, with the step to the new hash recorded instead of taken. */
      var before = load(), current = shell.current, go = shell.go, went = [];
      shell.go = function (hash, replace) { went.push(hash + (replace ? " replace" : " push")); };
      try {
        shell.current = {path: null, page: null};
        shell.pick("plain");
        var fromDoor = shell.choice() === "plain";
        shell.current = {path: "plain", page: "home"};
        shell.pick("security");
        var fromBar = shell.choice() === "security";
        return fromDoor && fromBar && went.join(",") === "#plain replace,#security push";
      } finally {
        shell.go = go;
        shell.current = current;
        try {
          if (before === null) window.localStorage.removeItem(KEY); else window.localStorage.setItem(KEY, before);
        } catch (e) { /* storage blocked */ }
      }
    }},
    {name: "shell: each route shows one place", run: function () {
      var before = shell.current, ok = true;
      var places = ["door", "path-plain", "path-security", "view-plain-home", "view-plain-all", "view-overview",
                    "view-findings", "view-logs"];
      [["#plain", ["path-plain", "view-plain-home"]], ["#plain/all", ["path-plain", "view-plain-all"]],
       ["#security", ["path-security", "view-overview"]], ["#security/findings", ["path-security", "view-findings"]],
       ["#problem-1", ["path-security", "view-findings"]],
       ["#logs", ["path-security", "view-logs"]], ["#door", ["door"]]].forEach(function (pair) {
        show(shell.parse(pair[0]));
        places.forEach(function (id) {
          ok = ok && document.getElementById(id).hidden === (pair[1].indexOf(id) < 0);
        });
      });
      show(before);
      return ok;
    }},
    {name: "shell: old links settle on their new address", run: function () {
      var before = shell.current, ok = true, first = R.findings[0];
      [["#problem-1", first ? "#security/findings/" + encodeURIComponent(first.id) : "#security/findings"],
       ["#all", "#security/findings"], ["#logs", "#security/logs"], ["#log-WH-001", "#security/logs/WH-001"],
       ["#explorer", "#security/explorer"]].forEach(function (pair) {
        shell.route(pair[0]);
        ok = ok && window.location.hash === pair[1];
      });
      history.replaceState(null, "", "#selftest");
      show(before);
      return ok;
    }},
    {name: "shell: a new path opens at the top", run: function () {
      var before = shell.current;
      show({path: "security", page: "findings", arg: "", query: ""});
      window.scrollTo(0, 400);
      var scrolled = window.pageYOffset > 0;
      show({path: "plain", page: "home"});
      var top = window.pageYOffset === 0;
      show(before);
      return scrolled && top;
    }}
  );
})();
