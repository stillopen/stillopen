/* Security Rules: every rule that ran (check rules, the hunt pack, your own), and the selected rule beside the
   list (#security/rules/<id>): its level, sources, hits, findings, and its YAML with copy when the report holds it. */
(function () {
  "use strict";
  var SO = window.SO, R = SO.R, V = SO.V, vx = SO.vx, H = R.hunt || null;
  var ORIGINS = {check: "Check rule", pack: "Hunt pack", user: "Your rule"};
  var raw = {}, byId = {}, rows = [], detail, frame;
  ((H && H.rules) || []).forEach(function (rule) { raw[rule.id] = rule; });
  R.findings.forEach(function (f) { byId[f.id] = f; });

  function rowFor(rule) {
    var row = SO.el("a", "vx-frow");
    row.href = "#security/rules/" + encodeURIComponent(rule.id);
    SO.add(row, SO.levelTag(rule.level), SO.el("span", "vx-mono vx-dim", rule.id),
            SO.el("span", "vx-frow-title", rule.title), SO.el("span", "vx-mono vx-dim vx-frow-conf", ORIGINS[rule.origin] || rule.origin),
            rule.hits ? SO.el("span", "vx-hot vx-mono", SO.plural(rule.hits, "hit")) : SO.el("span", "vx-mono vx-dim", "0 hits"));
    return row;
  }

  function fact(list, term, value) {
    SO.add(list, SO.el("dt", "vx-label", term), SO.add(SO.el("dd"), value));
  }

  function ruleDetail(rule) {
    var box = SO.el("article", "vx-detail");
    var head = SO.el("header", "vx-dhead");
    var tags = SO.el("div", "vx-dtags");
    SO.add(tags, SO.levelTag(rule.level), SO.el("span", "vx-mono", rule.id),
            SO.el("span", "vx-mono vx-dim", ORIGINS[rule.origin] || rule.origin));
    var source = raw[rule.id] || {};
    SO.add(head, tags, SO.el("h2", "vx-dtitle", rule.title), source.description ? SO.el("p", "vx-note", source.description) : null);
    box.appendChild(head);
    var facts = SO.el("dl", "vx-facts");
    fact(facts, "Log sources", rule.sources.join(", ") || "None");
    var hits = SO.el("span");
    SO.add(hits, SO.el("span", rule.hits ? "vx-hot vx-mono" : "vx-mono", SO.plural(rule.hits, "hit")),
            rule.first ? SO.el("span", "vx-mono vx-dim", " from " + vx.when(rule.first) + " to " + vx.when(rule.last)) : null);
    if (rule.hits) hits.appendChild(vx.link("Events \u2192", "#security/logs/" + encodeURIComponent(rule.id), "vx-inline-link"));
    fact(facts, "Hits", hits);
    var owners = SO.el("span", "vx-links");
    rule.findings.forEach(function (id) {
      var link = SO.el("a", null, byId[id] ? byId[id].title : id);
      link.href = SO.findingHref(id);
      owners.appendChild(link);
    });
    fact(facts, "Findings", rule.findings.length ? owners : "None");
    if (source.falsepositives && source.falsepositives.length) fact(facts, "Could also be", source.falsepositives.join("; "));
    box.appendChild(facts);
    var yaml = SO.el("section", "vx-dsec");
    var yamlHead = SO.el("div", "vx-prompt-head");
    yamlHead.appendChild(SO.el("h3", "vx-label", "YAML"));
    var finding = rule.yaml ? byId[rule.yaml] : null;
    if (finding) {
      var text = finding.detection.sigma_rule;
      yamlHead.appendChild(vx.copy("Copy rule", text));
      var art = SO.el("div", "artifact");
      var pre = SO.el("pre", "code");
      text.split("\n").forEach(function (line) {
        pre.appendChild(SO.add(SO.el("div", "ln"), SO.el("span", "g", ""), SO.highlight(line, "yaml")));
      });
      art.appendChild(pre);
      SO.add(yaml, yamlHead, art);
    } else {
      SO.add(yaml, yamlHead, SO.el("p", "vx-note", "Its YAML is in " + rule.file + "."));
    }
    box.appendChild(yaml);
    return box;
  }

  function show(id) {
    var rule = null;
    V.rules.forEach(function (row) { if (row.id === id) rule = row; });
    rows.forEach(function (row) {
      if (rule && row.rule.id === rule.id) row.node.setAttribute("aria-current", "true");
      else row.node.removeAttribute("aria-current");
    });
    if (!detail) return;
    detail.textContent = "";
    frame.classList.toggle("is-open", !!rule);
    if (!rule) {
      detail.appendChild(SO.el("p", "vx-note vx-empty", "Select a rule to see its YAML."));
      return;
    }
    SO.add(detail, vx.link("\u2190 All rules", "#security/rules", "vx-back"), ruleDetail(rule));
  }
  SO.secRoutes.rules = function (arg) { show(arg); };

  SO.register(function rulesPage() {
    var page = document.getElementById("view-rules");
    var head = SO.el("div", "vx-page-head vx-page-head-tight");
    SO.add(head, SO.el("h1", "vx-page-title", "Rules"),
            SO.el("p", "vx-label", V.hunt.hunted ? SO.plural(V.rules.length, "rule") + " ran" : ""));
    page.appendChild(head);
    if (!V.hunt.hunted) {
      page.appendChild(SO.el("p", "vx-lede", V.hunt.note));
      return;
    }
    frame = SO.el("div", "vx-fx");
    var list = SO.el("div", "vx-fx-list");
    list.setAttribute("aria-label", "Rules");
    V.rules.forEach(function (rule) {
      var row = {rule: rule, node: rowFor(rule)};
      rows.push(row);
      list.appendChild(row.node);
    });
    detail = SO.el("div", "vx-fx-detail vx-panel");
    detail.id = "rl-detail";
    SO.add(frame, list, detail);
    page.appendChild(frame);
    show("");
  });

  SO.selftests.push({name: "rules: one row per rule that ran", run: function () {
    return document.querySelectorAll("#view-rules .vx-frow").length === (V.hunt.hunted ? V.rules.length : 0);
  }});
})();
