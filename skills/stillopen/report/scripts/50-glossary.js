/* Jargon helper: the first time a term appears in an opened problem it gets a dotted
   underline; hovering, focusing or tapping it shows a short plain definition. */
(function () {
  "use strict";
  var SO = window.SO;
  SO.GLOSSARY = [
    ["webhook", "A message another service sends to your app when something happens, such as a payment."],
    ["signature", "A code attached to a message that proves who sent it."],
    ["row-level security", "Database rules that decide which rows each user may read or change."],
    ["policy", "One row-level security rule."],
    ["anon key", "The public key your website uses to talk to Supabase. Safe to share only if row-level security is on."],
    ["service-role key", "A Supabase master key that skips every row-level security rule. It must never leave your server."],
    ["secret key", "A password for a service such as Stripe that lets its holder act as your app."],
    ["publishable key", "A key that is designed to be public."],
    ["redirect allowlist", "The sites your login system may send people back to, carrying their login."],
    ["PKCE", "A sign-in method where a login link only works in the browser that asked for it."],
    ["implicit flow", "An older sign-in method that puts the login itself in the link."],
    ["session", "What keeps a user signed in."],
    ["environment variable", "A setting read when the app starts, often holding keys."],
    ["bundle", "The JavaScript files every visitor downloads."],
    ["migration", "A file that changes the database's structure."],
    ["entitlement", "Whether a user's plan includes something."],
    ["Sigma rule", "A standard format for describing suspicious log entries to security tools."],
    ["log", "The record a service keeps of every request or event, with its time."],
    ["hit", "A log entry, or a burst of them, that matched a hunt rule. A lead to look into, not proof."],
    ["IP address", "The network address a request came from. It points to a device or network, not a person."],
    ["user agent", "The name a browser or tool sends with each request. Easy to fake."],
    ["CWE", "A public catalogue of software weaknesses."],
    ["ASVS", "OWASP's catalogue of security requirements for web apps."]
  ].sort(function (a, b) { return b[0].length - a[0].length; });

  function escape(text) { return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }
  var patterns = SO.GLOSSARY.map(function (entry) {
    return {term: entry[0], definition: entry[1], re: new RegExp("\\b" + escape(entry[0]) + "s?\\b", "i")};
  });
  var SKIP = ".code, .copybox, button, a, code, .mono, .term, .badge, .vx-mono, .vx-label, .vx-tag, .vx-sev";

  function wrap(node, seen) {
    var text = node.nodeValue, best = null;
    patterns.forEach(function (pattern) {
      if (seen[pattern.term]) return;
      var match = pattern.re.exec(text);
      if (match && (best === null || match.index < best.index)) best = {index: match.index, length: match[0].length, pattern: pattern};
    });
    if (!best) return;
    seen[best.pattern.term] = true;
    var after = node.splitText(best.index);
    var rest = after.splitText(best.length);
    var term = SO.el("span", "term", after.nodeValue);
    term.tabIndex = 0;
    term.dataset.definition = best.pattern.definition;
    term.setAttribute("aria-describedby", "tip");
    after.parentNode.replaceChild(term, after);
    wrap(rest, seen);
  }

  SO.hooks.glossify = function (root) {
    var walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, null);
    var nodes = [];
    while (walker.nextNode()) {
      var node = walker.currentNode;
      if (node.parentElement && !node.parentElement.closest(SKIP)) nodes.push(node);
    }
    var seen = {};
    nodes.forEach(function (node) { wrap(node, seen); });
  };

  var tip = document.getElementById("tip");
  var pinned = null;
  function show(term) {
    tip.textContent = term.dataset.definition;
    tip.hidden = false;
    var rect = term.getBoundingClientRect();
    var top = rect.bottom + 8;
    if (top + tip.offsetHeight > window.innerHeight) top = rect.top - tip.offsetHeight - 8;
    tip.style.top = Math.max(8, top) + "px";
    tip.style.left = Math.max(8, Math.min(rect.left, window.innerWidth - tip.offsetWidth - 8)) + "px";
  }
  function hide() { tip.hidden = true; pinned = null; }
  function term(event) { return event.target && event.target.closest ? event.target.closest(".term") : null; }
  document.addEventListener("mouseover", function (event) { var t = term(event); if (t) show(t); });
  document.addEventListener("mouseout", function (event) { if (term(event) && !pinned) hide(); });
  document.addEventListener("focusin", function (event) { var t = term(event); if (t) show(t); });
  document.addEventListener("focusout", function (event) { if (term(event)) hide(); });
  document.addEventListener("click", function (event) {
    var t = term(event);
    if (t) { pinned = t; show(t); } else if (pinned) hide();
  });
  window.addEventListener("scroll", function () { if (!tip.hidden) hide(); }, {passive: true});
})();
