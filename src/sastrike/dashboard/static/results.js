// Results: what the scan found, in sections, plus coverage, cost and the reports.

import * as api from "/static/api.js";
import { errorBox, explain, h, money, replace, when } from "/static/dom.js";
import { SEVERITIES, countBy, enginesOf, findingCard, hiddenNote, mergeByFingerprint, severityCounts, severityOf, statusPill } from "/static/findings.js";
import { severityBar } from "/static/home.js";

const REPORTS = [
  ["FINDINGS-INVENTORY.md", "Markdown report"],
  ["findings.sarif", "SARIF file"],
];

const distinct = (findings) => mergeByFingerprint(findings);
const counts = severityCounts;

function findingList(findings, emptyText) {
  const severityFilter = h("select", { "aria-label": "Filter by severity" }, h("option", { value: "", text: "All severities" }), SEVERITIES.map((s) => h("option", { value: s, text: s })));
  const statuses = Array.from(countBy(findings, (f) => f.status).keys()).sort();
  const statusFilter = h("select", { "aria-label": "Filter by status" }, h("option", { value: "", text: "All statuses" }), statuses.map((s) => h("option", { value: s, text: s })));
  const search = h("input", { type: "text", placeholder: "Search title or file", "aria-label": "Search findings" });
  const list = h("div", {});
  const shown = h("p", { class: "muted" });
  function draw() {
    const needle = search.value.trim().toLowerCase();
    const rows = findings.filter(
      (f) =>
        (!severityFilter.value || severityOf(f) === severityFilter.value) &&
        (!statusFilter.value || f.status === statusFilter.value) &&
        (!needle || `${f.title} ${f.location ? f.location.path : ""}`.toLowerCase().includes(needle)),
    );
    shown.textContent = `Showing ${Math.min(rows.length, 200)} of ${findings.length}`;
    replace(list, rows.length ? rows.slice(0, 200).map((f) => findingCard(f)) : h("p", { class: "empty", text: findings.length ? "Nothing matches the filters." : emptyText }));
  }
  for (const control of [severityFilter, statusFilter, search]) control.addEventListener("input", draw);
  draw();
  return h("div", {}, h("div", { class: "row-inline filters" }, severityFilter, statusFilter, search), shown, list);
}

export function mount(root, { runId, data }) {
  const manifest = data.manifest || {};
  const totals = data.totals || {};
  const body = h("div", {}, h("p", { class: "muted", text: "Loading results…" }));
  const message = h("div", {});

  async function download(path, name) {
    replace(message);
    try {
      await api.download(path, name);
    } catch (err) {
      replace(message, errorBox(explain(err)));
    }
  }

  async function load() {
    let raw;
    let coverage;
    try {
      [raw, coverage] = await Promise.all([api.get(`/api/runs/${runId}/findings`), api.get(`/api/runs/${runId}/coverage`)]);
    } catch (err) {
      replace(body, errorBox(explain(err)));
      return;
    }
    const all = distinct(raw);
    const isDep = (f) => enginesOf(f).has("sca");
    const isSecret = (f) => enginesOf(f).has("secrets") && !isDep(f);
    const code = all.filter((f) => !isDep(f) && !isSecret(f));
    const deps = all.filter(isDep);
    const secrets = all.filter(isSecret);
    const c = counts(all);
    const top = code.slice(0, 5);
    const byEngine = Array.from(countBy(all.flatMap((f) => Array.from(enginesOf(f)).map((e) => ({ e }))), (x) => x.e).entries()).sort((a, b) => b[1] - a[1]);
    const byCategory = Array.from(countBy(code, (f) => f.category || "other").entries()).sort((a, b) => b[1] - a[1]).slice(0, 8);
    const coverageRows = Object.entries(coverage.counts || {}).sort();
    const notAnalysed = coverage.not_analyzed || [];
    const reviewed = all.filter((f) => f.status === "approved").length;

    const panels = {
      overview: () =>
        h(
          "div",
          {},
          h(
            "div",
            { class: "grid-2" },
            h(
              "div",
              { class: "card" },
              h("h3", { text: "Most severe code findings" }),
              top.length ? top.map((f) => findingCard(f)) : h("p", { class: "empty", text: "No code findings were reported." }),
              code.length > top.length ? h("button", { class: "ghost", text: `See all ${code.length} code findings`, onclick: () => select("code") }) : null,
            ),
            h(
              "div",
              {},
              h(
                "div",
                { class: "card" },
                h("h3", { text: "Where the findings came from" }),
                byEngine.length ? h("dl", { class: "kv" }, byEngine.map(([engine, n]) => [h("dt", { text: engine }), h("dd", { text: n })])) : h("p", { class: "empty", text: "Nothing reported." }),
              ),
              h(
                "div",
                { class: "card" },
                h("h3", { text: "Code findings by type" }),
                byCategory.length ? h("dl", { class: "kv" }, byCategory.map(([cat, n]) => [h("dt", { text: cat }), h("dd", { text: n })])) : h("p", { class: "empty", text: "Nothing reported." }),
              ),
              h(
                "div",
                { class: "card" },
                h("h3", { text: "This scan" }),
                h(
                  "dl",
                  { class: "kv" },
                  h("dt", { text: "Languages" }),
                  h("dd", { text: (manifest.stacks || []).map((s) => s.stack).join(", ") || "none detected" }),
                  h("dt", { text: "Mode" }),
                  h("dd", { text: manifest.mode || "full" }),
                  h("dt", { text: "Reviewed by you" }),
                  h("dd", { text: `${reviewed} of ${all.length}` }),
                  h("dt", { text: "Spent" }),
                  h("dd", { text: `${money(totals.total_usd || 0, 4)} of ${money(manifest.budget_usd)}` }),
                ),
              ),
            ),
          ),
        ),
      code: () => h("div", { class: "card" }, hiddenNote(raw), findingList(code, "No code findings were reported.")),
      deps: () =>
        h("div", { class: "card" }, h("p", { class: "muted", text: "Packages this project uses that have a published vulnerability. Updating the package is usually the fix." }), findingList(deps, "No vulnerable dependencies were reported.")),
      secrets: () => h("div", { class: "card" }, h("p", { class: "muted", text: "Keys, passwords and tokens found in the source. The values are redacted here." }), findingList(secrets, "No secrets were found in the code.")),
      coverage: () =>
        h(
          "div",
          { class: "card" },
          coverage.available
            ? [
                h("dl", { class: "kv" }, coverageRows.map(([status, n]) => [h("dt", { text: status }), h("dd", { text: n })])),
                notAnalysed.length
                  ? h("details", {}, h("summary", { text: `${notAnalysed.length} files were not analysed` }), h("table", {}, h("tbody", {}, notAnalysed.slice(0, 200).map((e) => h("tr", {}, h("td", { class: "mono", text: e.path || "" }), h("td", { class: "muted", text: e.reason || e.status || "" }))))))
                  : null,
              ]
            : h("p", { class: "empty", text: "No code index was built for this scan, so coverage is unknown." }),
          h("p", { class: "muted", text: "Findings are candidates for review. A scan with no findings does not prove the code has no vulnerabilities." }),
        ),
    };
    const tabs = [
      ["overview", "Overview", null],
      ["code", "Code findings", code.length],
      ["deps", "Dependencies", deps.length],
      ["secrets", "Secrets", secrets.length],
      ["coverage", "Coverage", null],
    ];
    const panel = h("div", { class: "tab-panel" });
    const tabBar = h("div", { class: "tabs", role: "tablist" });
    function select(key) {
      for (const button of tabBar.children) button.classList.toggle("active", button.dataset.key === key);
      replace(panel, panels[key]());
    }
    for (const [key, label, n] of tabs) {
      const button = h("button", { class: "tab", role: "tab", "data-key": key, onclick: () => select(key) }, label, n === null ? null : h("span", { class: "count", text: n }));
      tabBar.appendChild(button);
    }

    replace(
      body,
      manifest.status === "failed" ? h("div", { class: "alert", text: "This scan failed before it finished. The findings below are what it had recorded." }) : null,
      h(
        "div",
        { class: "stats" },
        SEVERITIES.map((s) => h("div", { class: "stat" }, h("div", { class: `n ${s}`, text: c[s] }), h("div", { class: "l", text: s }))),
        h("div", { class: "stat" }, h("div", { class: "n", text: all.length }), h("div", { class: "l", text: "findings in total" })),
      ),
      severityBar(c),
      h(
        "div",
        { class: "card share" },
        h("div", {}, h("h3", { text: "Share this scan" }), h("p", { class: "muted", text: "One page with the summary and every finding. It contains no paths from this computer and can be sent as it is." })),
        h(
          "div",
          { class: "row-inline" },
          h("button", { class: "primary", text: "Download shareable report", onclick: () => download(`/api/runs/${runId}/share`, `sastrike-report-${manifest.target_name || runId}.html`) }),
          REPORTS.map(([name, label]) => h("button", { text: label, onclick: () => download(`/api/runs/${runId}/files/${name}`, `${runId}-${name}`) })),
        ),
        message,
      ),
      tabBar,
      panel,
    );
    select("overview");
  }

  replace(
    root,
    h("div", { class: "row-inline" }, h("h2", { text: `Results for ${manifest.target_name || ""}` }), statusPill(manifest.status)),
    h("p", { class: "sub", text: `${when(manifest.created_at)} · ${runId}` }),
    body,
  );
  load();
  return () => {};
}
