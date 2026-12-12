// Home: a dashboard of every scan on this computer, and the way into a new one.

import * as api from "/static/api.js";
import { errorBox, explain, h, money, replace, when } from "/static/dom.js";
import { SEVERITIES, statusPill } from "/static/findings.js";

// A thin bar split by severity, sized by count.
export function severityBar(counts) {
  const total = SEVERITIES.reduce((sum, s) => sum + (counts[s] || 0), 0);
  const bar = h("div", { class: "sevbar", role: "img", "aria-label": SEVERITIES.map((s) => `${counts[s] || 0} ${s}`).join(", ") });
  if (!total) return bar;
  for (const s of SEVERITIES) {
    if (!counts[s]) continue;
    const part = h("span", { class: `seg ${s}`, title: `${counts[s]} ${s}` });
    part.style.width = `${(counts[s] / total) * 100}%`;
    bar.appendChild(part);
  }
  return bar;
}

function stat(value, label, cls) {
  return h("div", { class: "stat" }, h("div", { class: `n ${cls || ""}`, text: value }), h("div", { class: "l", text: label }));
}

function runCard(run) {
  const counts = run.counts || {};
  const note = run.locked_by_other ? "running in another process" : run.active ? "running now" : "";
  const chips = SEVERITIES.filter((s) => counts[s]).map((s) => h("span", { class: `chip ${s}`, text: `${counts[s]} ${s}` }));
  const card = h(
    "a",
    { class: "run-card", href: `#/run/${run.run_id}` },
    h("div", { class: "run-top" }, h("span", { class: "run-name", text: run.target_name || "?" }), statusPill(run.status)),
    h("div", { class: "muted", text: `${when(run.created_at)}${note ? ` · ${note}` : ""}` }),
    severityBar(counts),
    h("div", { class: "chips" }, chips.length ? chips : h("span", { class: "muted", text: "No findings recorded" })),
    h(
      "div",
      { class: "run-foot muted" },
      h("span", { text: `${run.findings_total || 0} findings` }),
      h("span", { text: `${money(run.spent_usd || 0)} of ${money(run.budget_usd)}` }),
      h("span", { text: (run.stacks || []).map((s) => s.stack).join(", ") || "no language detected" }),
    ),
  );
  return card;
}

export function mount(root) {
  const body = h("div", {}, h("p", { class: "muted", text: "Loading scans…" }));
  replace(
    root,
    h(
      "section",
      { class: "hero" },
      h("div", {}, h("h2", { text: "Your scans" }), h("p", { class: "sub", text: "Everything Sastrike has scanned on this computer." })),
      h("a", { class: "btn primary", href: "#/new", text: "New scan" }),
    ),
    body,
  );

  async function load() {
    let runs;
    try {
      runs = await api.get("/api/runs");
    } catch (err) {
      replace(body, errorBox(explain(err)));
      return;
    }
    if (!runs.length) {
      replace(
        body,
        h(
          "div",
          { class: "card empty-state" },
          h("h3", { text: "No scans yet" }),
          h("p", { text: "Upload a project, read the cost estimate, and start your first scan." }),
          h("ol", { class: "steps" }, h("li", { text: "Upload a zip or pick a folder" }), h("li", { text: "Check the estimate — free" }), h("li", { text: "Start the scan and review the findings" })),
          h("a", { class: "btn primary", href: "#/new", text: "Start your first scan" }),
        ),
      );
      return;
    }
    const totals = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
    let spent = 0;
    for (const run of runs) {
      spent += Number(run.spent_usd || 0);
      for (const s of SEVERITIES) totals[s] += (run.counts || {})[s] || 0;
    }
    const waiting = runs.filter((r) => r.status === "paused" && r.phase === "approval");
    replace(
      body,
      h(
        "div",
        { class: "stats" },
        stat(runs.length, runs.length === 1 ? "scan" : "scans"),
        stat(totals.critical, "critical", "critical"),
        stat(totals.high, "high", "high"),
        stat(totals.medium, "medium", "medium"),
        stat(totals.low + totals.info, "low and info", "low"),
        stat(money(spent), "spent in total"),
      ),
      waiting.length
        ? h(
            "div",
            { class: "note attention" },
            `${waiting.length === 1 ? "One scan is" : `${waiting.length} scans are`} waiting for your review: `,
            waiting.map((r, i) => [i ? ", " : "", h("a", { href: `#/run/${r.run_id}`, text: r.target_name })]),
          )
        : null,
      h("h3", { class: "section-title", text: "All scans" }),
      h("div", { class: "run-grid" }, runs.map(runCard)),
    );
  }

  load();
  const timer = setInterval(load, 5000);
  return () => clearInterval(timer);
}
