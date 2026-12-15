/* Core: data, labels, DOM helpers, code blocks, copy, theme, views and the module registry.
   Every module draws with text nodes only; nothing is ever parsed as HTML. */
(function () {
  "use strict";
  var SO = window.SO = {};
  var R = SO.R = JSON.parse(document.getElementById("report-data").textContent);
  /* The view model (lib/viewmodel.py): every number and plain sentence the dashboard shows. */
  SO.V = JSON.parse(document.getElementById("view-data").textContent);

  SO.SEVERITIES = ["critical", "high", "medium", "low", "info"];
  /* Severities by their security names; the plain urgency words come from the view model. */
  SO.SEV_NAME = {critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info"};
  SO.FOUND_BY = {code: "Code check", config: "Settings check", reasoning: "Reasoning", probe: "Live test"};
  SO.READ_FROM = {cli: "through its CLI", mcp: "through MCP", fixture: "from a recorded fixture"};

  SO.sev = function (value) { return SO.SEVERITIES.indexOf(value) >= 0 ? value : "info"; };
  SO.plural = function (n, one, many) { return n + " " + (n === 1 ? one : (many || one + "s")); };

  /* Characters that draw nothing or reorder the text around them (control characters but tab and newline, line and
     paragraph separators, bidirectional controls, zero-width characters, tag characters) are written out as
     [U+202E], so a path, a code line or a log value from the audited project cannot show different text from what
     it holds, and what a button copies (a fix for Claude, a curl command) carries nothing hidden, no escape sequence
     a terminal would act on when it is pasted. The report's own words have none of them. */
  var HIDDEN = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u061C\u180E\u200B\u200E\u200F\u2028-\u202E\u2060-\u2064\u2066-\u206F\uFEFF\uFFF9-\uFFFB]|\uDB40[\uDC00-\uDC7F\uDD00-\uDDEF]/g;
  SO.shown = function (text) {
    return String(text).replace(HIDDEN, function (ch) {
      var hex = ch.codePointAt(0).toString(16).toUpperCase();
      return "[U+" + (hex.length < 4 ? "0000".slice(hex.length) : "") + hex + "]";
    });
  };

  SO.el = function (tag, cls, text) {
    var node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = SO.shown(text);
    return node;
  };
  SO.add = function (parent) {
    for (var i = 1; i < arguments.length; i++) {
      var child = arguments[i];
      if (child === null || child === undefined || child === false) continue;
      parent.appendChild(typeof child === "string" ? document.createTextNode(SO.shown(child)) : child);
    }
    return parent;
  };

  /* Times are shown in the viewer's own time zone. */
  SO.localTime = function (iso, withTime) {
    var date = new Date(iso);
    if (isNaN(date.getTime())) return iso;
    var opts = {day: "numeric", month: "long", year: "numeric"};
    if (withTime) { opts.hour = "numeric"; opts.minute = "2-digit"; }
    return date.toLocaleString(undefined, opts);
  };
  SO.clock = function (iso) {
    var date = new Date(iso);
    if (isNaN(date.getTime())) return iso;
    function pad(n, width) { var s = String(n); while (s.length < width) s = "0" + s; return s; }
    return pad(date.getHours(), 2) + ":" + pad(date.getMinutes(), 2) + ":" + pad(date.getSeconds(), 2) + "." +
      pad(date.getMilliseconds(), 3);
  };

  /* Problems are numbered 1..N in display order (severity, then check, then place). */
  SO.problems = R.findings.map(function (f, i) { return {n: i + 1, f: f}; });
  /* Maps keyed by ids from the data or the address have no prototype, so a name such as constructor finds nothing. */
  SO.events = Object.create(null);
  (R.run.activity || []).forEach(function (event) { SO.events[event.id] = event; });
  SO.checkRun = Object.create(null);
  (R.run.activity || []).forEach(function (event) {
    if (event.action === "check.run" && event.check_id) SO.checkRun[event.check_id] = event;
  });

  /* Light syntax colouring for evidence. Works line by line on text only. */
  var KEYWORDS = {
    js: /^(?:import|from|export|default|const|let|var|function|async|await|return|if|else|try|catch|throw|new|typeof|type|interface|class|extends|of|in|for|while|null|undefined|true|false)$/,
    py: /^(?:import|from|as|def|async|await|return|if|elif|else|for|while|try|except|raise|with|class|None|True|False|and|or|not|in|is|lambda|pass)$/,
    sql: /^(?:create|table|alter|enable|disable|row|level|security|policy|on|for|to|using|with|check|select|insert|update|delete|all|primary|key|references|not|null|default|if|exists|drop|cascade|true|false|and|or)$/i
  };
  var COMMENT = {js: "//", py: "#", sql: "--", env: "#", yaml: "#"};
  SO.langOf = function (loc) {
    if (!loc || loc.source !== "file") return "plain";
    var name = loc.path.split("/").pop();
    if (/\.(?:[cm]?[jt]sx?)$/.test(name)) return "js";
    if (/\.py$/.test(name)) return "py";
    if (/\.sql$/.test(name)) return "sql";
    if (/^\.env/.test(name)) return "env";
    if (/\.ya?ml$/.test(name)) return "yaml";
    return "plain";
  };
  SO.highlight = function (text, lang) {
    var span = SO.el("span", "x");
    text = SO.shown(text);
    if (lang === "plain" || !COMMENT[lang]) { span.textContent = text; return span; }
    var marker = COMMENT[lang], at = -1, quote = null;
    for (var i = 0; i < text.length; i++) {
      var ch = text.charAt(i);
      if (quote) { if (ch === "\\") i++; else if (ch === quote) quote = null; continue; }
      if (ch === "\"" || ch === "'" || ch === "`") { quote = ch; continue; }
      if (text.substr(i, marker.length) === marker) { at = i; break; }
    }
    var code = at >= 0 ? text.slice(0, at) : text;
    var re = /("(?:[^"\\]|\\.)*"?|'(?:[^'\\]|\\.)*'?|`(?:[^`\\]|\\.)*`?)|([A-Za-z_$][\w$]*)/g;
    var last = 0, m;
    while ((m = re.exec(code)) !== null) {
      if (m.index > last) span.appendChild(document.createTextNode(code.slice(last, m.index)));
      if (m[1]) span.appendChild(SO.el("span", "s", m[1]));
      else if (KEYWORDS[lang] && KEYWORDS[lang].test(m[2])) span.appendChild(SO.el("span", "k", m[2]));
      else span.appendChild(document.createTextNode(m[2]));
      last = re.lastIndex;
    }
    if (last < code.length) span.appendChild(document.createTextNode(code.slice(last)));
    if (at >= 0) span.appendChild(SO.el("span", "c", text.slice(at)));
    return span;
  };
  /* A snippet with numbered lines and the cited line lit. tone: red, green or another tone. */
  SO.codeBlock = function (loc, tone) {
    var pre = SO.el("pre", "code tone-" + (tone || "red"));
    var lang = SO.langOf(loc);
    loc.snippet.split("\n").forEach(function (text, i) {
      var number = loc.snippet_start + i;
      var row = SO.el("div", "ln" + (number === loc.line ? " lit" : ""));
      row.appendChild(SO.el("span", "g", loc.source === "file" ? number : ""));
      row.appendChild(SO.highlight(text, lang));
      pre.appendChild(row);
    });
    return pre;
  };
  SO.locationLabel = function (loc) {
    return loc.source === "file" && loc.line ? loc.path + ":" + loc.line : loc.path;
  };
  SO.artifact = function (loc, tone) {
    var box = SO.el("div", "artifact");
    var head = SO.el("div", "artifact-head");
    head.appendChild(SO.el("span", "mono", SO.locationLabel(loc)));
    head.appendChild(SO.el("span", null, {file: "Source", config: "Provider setting", http: "Live request"}[loc.source] || ""));
    box.appendChild(head);
    box.appendChild(SO.codeBlock(loc, tone));
    return box;
  };
  SO.diffBlock = function (diff) {
    var pre = SO.el("pre", "code diff");
    diff.split("\n").forEach(function (line) {
      var cls = "ln", mark = "", body = line;
      if (/^(\+\+\+|---)/.test(line)) cls += " meta";
      else if (/^@@/.test(line)) cls += " hunk";
      else if (line.charAt(0) === "+") { cls += " add"; mark = "+"; body = line.slice(1); }
      else if (line.charAt(0) === "-") { cls += " del"; mark = "-"; body = line.slice(1); }
      else if (line.charAt(0) === " ") body = line.slice(1);
      var row = SO.el("div", cls);
      row.appendChild(SO.el("span", "g", mark));
      row.appendChild(SO.el("span", "x", body));
      pre.appendChild(row);
    });
    return pre;
  };

  /* Copy to the clipboard, with a fallback for pages opened from disk. */
  SO.copy = function (text, button) {
    text = SO.shown(text);
    var label = button.dataset.label || button.textContent;
    button.dataset.label = label;
    function done(word) {
      button.lastChild.textContent = word;
      setTimeout(function () { button.lastChild.textContent = label; }, 1600);
    }
    function fallback() {
      var area = SO.el("textarea", "offscreen");
      area.value = text;
      area.setAttribute("readonly", "");
      document.body.appendChild(area);
      area.select();
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
      document.body.removeChild(area);
      done(ok ? "Copied" : "Select and copy");
    }
    if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(function () { done("Copied"); }, fallback);
    else fallback();
  };

  /* Registry: modules add renderers, self-tests and hooks; 90-boot.js runs them. */
  SO.renderers = [];
  SO.register = function (fn) { SO.renderers.push(fn); };
  SO.hooks = {};
  SO.selftests = [];
  /* The security path's pages, in sidebar order. */
  SO.views = [{id: "overview", label: "Overview"}, {id: "findings", label: "Findings"}, {id: "logs", label: "Log hunt"},
               {id: "checks", label: "Checks"}, {id: "explorer", label: "Explorer"}, {id: "rules", label: "Rules"}];
  SO.showView = function (id) {
    SO.views.forEach(function (view) {
      document.getElementById("view-" + view.id).hidden = view.id !== id;
    });
  };

  /* Theme: light unless the system prefers dark; a choice made here is remembered. */
  var root = document.documentElement;
  function stored() { try { return window.localStorage.getItem("stillopen-theme"); } catch (e) { return null; } }
  SO.setTheme = function (theme, save) {
    root.setAttribute("data-theme", theme);
    if (save) { try { window.localStorage.setItem("stillopen-theme", theme); } catch (e) { /* storage blocked */ } }
  };
  var prefersDark = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches;
  SO.setTheme(stored() || (prefersDark ? "dark" : "light"), false);
})();
