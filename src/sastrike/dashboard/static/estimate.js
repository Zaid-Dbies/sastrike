// Estimate & consent: what would be scanned, what it would cost, what would be sent. The one button
// here is the only place a paid scan can begin.

import * as api from "/static/api.js";
import { errorBox, explain, h, money, replace } from "/static/dom.js";

const AGENT_LABELS = {
  sast: ["AI review", "Reads the code feature by feature and reports candidate bugs."],
  auditor: ["Audit", "A second agent re-checks each candidate and removes false positives."],
  report: ["Report", "Writes the plain-language report."],
  "live-verify": ["Live checks", "Only used if you run live checks later."],
  researcher: ["Research", "Only used if you run research."],
  pt: ["Live testing", "Only used if you run live checks later."],
  orchestrator: ["Planning", "Splits the work into parts."],
};

const REASON_LABELS = {
  "user-exclude": "left out by your settings",
  storage: "storage and cache folders",
  generated: "generated files",
  locale: "translation files",
  tests: "tests",
  "secret-file": "secret files (checked on this computer only)",
  "too-large": "too large",
  vendor: "third-party packages",
  "build-artifact": "build output",
  binary: "binary files",
};

function part(cls, fraction, title) {
  const node = h("span", { class: cls, title });
  node.style.width = `${Math.max(0, Math.min(100, fraction * 100))}%`;
  return node;
}

export function mount(root, { runId, data, onStarted }) {
  const manifest = data.manifest || {};
  const estimate = data.estimate || null;
  const aset = data.aset || {};
  const message = h("div", {});
  const noAudit = !!manifest.no_audit;

  const total = estimate ? Number(estimate.total_usd) : NaN;
  const hasTotal = Number.isFinite(total);
  // Rows that count toward this scan: the audit row is listed but not charged when the audit is skipped.
  // Each step shows its expected cost (already corrected by finished scans), so the steps add up to
  // the total. Estimates saved before that figure existed only have the uncorrected one.
  const rows = ((estimate && estimate.per_agent) || []).map((a) => ({ ...a, usd: a.expected_usd ?? a.usd, skipped: noAudit && a.agent === "auditor" }));
  const biggest = Math.max(1e-9, ...rows.filter((a) => !a.skipped).map((a) => Number(a.usd) || 0));
  // An estimate made before prices had to be real has no expected figure per step, and its total
  // carries the safety margin of that time: say so instead of claiming that nothing is added.
  const fromBefore = rows.length > 0 && rows.every((a) => a.expected_usd == null);
  const counted = rows.filter((a) => !a.skipped).reduce((sum, a) => sum + (Number(a.usd) || 0), 0);
  const oldMargin = fromBefore && hasTotal ? total - counted : 0;
  // What the figure rests on: each model's price and where it is from, and what the token counts are.
  const basis = (estimate && estimate.basis) || [];

  // ---- what will be sent: the full notice, plus the key facts pulled out of it
  const notice = h("pre", { class: "consent", text: "Loading…" });
  const facts = h("div", { class: "facts" }, h("p", { class: "muted", text: "Loading…" }));
  const models = Array.from(new Set(Object.values(manifest.models || {}))).sort();
  api
    .get(`/api/runs/${runId}/consent`)
    .then((body) => {
      notice.textContent = body.text;
      const host = (/Endpoint host:\s*(\S+)/.exec(body.text) || [])[1] || "the provider you configured";
      const provider = (/Provider:\s*(\S+)/.exec(body.text) || [])[1] || "openai";
      replace(
        facts,
        h("div", { class: "fact" }, h("span", { class: "k", text: "Goes to" }), h("span", { class: "v", text: host }), h("span", { class: "muted", text: `provider: ${provider}` })),
        h("div", { class: "fact" }, h("span", { class: "k", text: "What is sent" }), h("span", { class: "v", text: `${aset.included_files ?? "?"} source files` }), h("span", { class: "muted", text: "in parts, as the review needs them" })),
        h("div", { class: "fact" }, h("span", { class: "k", text: "Secrets" }), h("span", { class: "v", text: "Removed first" }), h("span", { class: "muted", text: "keys, passwords and tokens are replaced before anything leaves" })),
        h("div", { class: "fact" }, h("span", { class: "k", text: "Models" }), h("span", { class: "v", text: models.join(", ") || "as configured" })),
      );
    })
    .catch((err) => {
      notice.textContent = explain(err);
      replace(facts, h("p", { class: "muted", text: "The details could not be loaded." }));
    });

  // ---- Docker: a PHP project scanned while Docker is off loses its PHP engines, so the AI review
  // has almost nothing to work from. Say so here, before the paid step.
  const dockerWarning = h("div", { class: "callout warn hidden", role: "alert" });
  const hasPhp = (manifest.stacks || []).some((s) => String(s.stack).startsWith("php"));
  async function checkDocker() {
    if (!hasPhp || !api.isControl()) return;
    let state;
    try {
      state = await api.get("/api/setup");
    } catch (err) {
      return;
    }
    const dockerOff = state.docker && !state.docker.ok;
    const phpOff = state.php && !state.php.ok;
    if (dockerOff || phpOff) {
      const again = h("button", { text: "Check again" });
      again.addEventListener("click", checkDocker);
      replace(
        dockerWarning,
        h("div", { class: "callout-icon", "aria-hidden": "true", text: "!" }),
        h(
          "div",
          { class: "grow" },
          h("strong", { text: dockerOff ? "Docker is not running" : "The PHP tools are not installed yet" }),
          h("p", { text: "This is a PHP project, and the PHP engines are not available. Without them the scan cannot map routes and data flows, and the AI review will cover very little." }),
          dockerOff
            ? h("p", { class: "muted", text: "Start Docker, press “Check again”, then create the scan again so the engines are included." })
            : h("p", { class: "muted" }, "Run this in the terminal, press “Check again”, then create the scan again: ", h("code", { text: state.php.fix || "uv run sastrike engines install" })),
        ),
        again,
      );
      dockerWarning.classList.remove("hidden");
    } else {
      dockerWarning.classList.add("hidden");
    }
  }
  checkDocker();

  // ---- start panel
  const budgetInput = h("input", { type: "number", min: "0.5", max: "1000", step: "0.5", value: String(manifest.budget_usd || ""), "aria-label": "Spending limit in USD" });
  const proceed = h("input", { type: "checkbox", id: "proceed" });
  const proceedRow = h("label", { class: "check hidden", for: "proceed" }, proceed, "Start anyway and stop at the limit");
  const start = h("button", { class: "primary big", text: `Start scan — estimated ${hasTotal ? money(total) : "$?"}` });
  const overNote = h("div", { class: "note hidden" });
  const meterFill = h("span", {});
  const meterText = h("p", { class: "muted" });

  function refresh() {
    const limit = Number(budgetInput.value || 0);
    const over = hasTotal && total > limit;
    meterFill.style.width = `${limit > 0 && hasTotal ? Math.min(100, (total / limit) * 100) : 0}%`;
    meterFill.parentElement.classList.toggle("over", over);
    const share = hasTotal && limit > 0 ? (total / limit) * 100 : 0;
    meterText.textContent = hasTotal && limit > 0 ? `The estimate is ${total > 0 && share < 1 ? "under 1" : Math.round(share)}% of your spending limit.` : "";
    overNote.classList.toggle("hidden", !over);
    overNote.textContent = over
      ? `The estimate (${money(total)}) is above the spending limit (${money(limit)}). Raise the limit, or tick the box to start anyway: the scan will stop when it reaches the limit.`
      : "";
    proceedRow.classList.toggle("hidden", !over);
    start.disabled = !estimate || (over && !proceed.checked);
  }
  budgetInput.addEventListener("input", refresh);
  proceed.addEventListener("change", refresh);

  start.addEventListener("click", async () => {
    replace(message);
    start.disabled = true;
    const body = { proceed_over_estimate: proceed.checked };
    const wanted = Number(budgetInput.value);
    if (Number.isFinite(wanted) && wanted > 0 && wanted !== Number(manifest.budget_usd)) body.budget_usd = wanted;
    try {
      await api.post(`/api/runs/${runId}/start`, body);
      onStarted();
    } catch (err) {
      if (err.status === 409 && /key/i.test(err.detail)) {
        replace(message, errorBox(err.detail), h("a", { class: "btn", href: "#/setup", text: "Open Setup" }));
      } else {
        replace(message, errorBox(explain(err)));
      }
      refresh();
    }
  });

  // ---- what will be scanned
  const excluded = Object.entries(aset.excluded_by_reason || {}).sort((a, b) => b[1] - a[1]);
  const leftOut = excluded.reduce((sum, [, n]) => sum + n, 0);
  const included = Number(aset.included_files || 0);
  const allFiles = included + leftOut;
  const stacks = (manifest.stacks || []).map((s) => s.stack);

  replace(
    root,
    h("p", { class: "eyebrow", text: "Step 2 of 3 · nothing has been sent or charged yet" }),
    h("h2", { text: `Estimate for ${manifest.target_name || "this project"}` }),
    h("p", { class: "sub", text: "Read what would be scanned, what it would cost and what would leave this computer. Then start, or walk away." }),
    dockerWarning,
    h(
      "div",
      { class: "estimate-layout" },
      h(
        "div",
        { class: "estimate-main" },
        // cost
        h(
          "section",
          { class: "card" },
          h("h3", { text: "Cost" }),
          h(
            "div",
            { class: "cost-head" },
            h("div", {}, h("div", { class: "cost-figure", text: hasTotal ? money(total) : "–" }), h("div", { class: "muted", text: "estimated for this scan" })),
            h("div", { class: "cost-limit" }, h("div", { class: "cost-figure small", text: money(budgetInput.value || manifest.budget_usd) }), h("div", { class: "muted", text: "spending limit" })),
          ),
          h("div", { class: "budget tall" }, meterFill),
          meterText,
          rows.length
            ? h(
                "div",
                { class: "cost-rows" },
                rows.map((a) => {
                  const [label, what] = AGENT_LABELS[a.agent] || [a.agent, ""];
                  const bar = h("div", { class: "mini-bar" }, part(a.skipped ? "off" : "on", a.skipped ? 0 : (Number(a.usd) || 0) / biggest, label));
                  return h(
                    "div",
                    { class: `cost-row${a.skipped ? " skipped" : ""}` },
                    h("div", { class: "cost-name" }, h("strong", { text: label }), h("span", { class: "muted", text: a.skipped ? "Skipped: you chose to skip the audit pass." : what })),
                    bar,
                    h("div", { class: "cost-amount" }, h("strong", { text: a.skipped ? "–" : money(a.usd) }), h("span", { class: "muted mono", text: a.model })),
                  );
                }),
              )
            : h("p", { class: "empty", text: "No estimate was produced for this scan." }),
          basis.length
            ? h("div", { class: "cost-basis" }, h("strong", { text: "What this figure rests on" }), h("ul", {}, basis.map((text) => h("li", { class: "muted", text }))))
            : null,
          oldMargin > 0.00005
            ? h("div", { class: "cost-row" }, h("div", { class: "cost-name" }, h("strong", { text: "Safety margin" }), h("span", { class: "muted", text: "This estimate was made by an earlier version of Sastrike, which added a margin on top of the steps." })), h("div", {}), h("div", { class: "cost-amount" }, h("strong", { text: `+${money(oldMargin)}` })))
            : null,
          h("p", { class: "muted", text: `${fromBefore ? "" : "Nothing is added on top of the calculation. "}It is an estimate, not a quote: the scan pauses if it reaches your spending limit, and you can raise the limit and resume.` }),
        ),
        // scope
        h(
          "section",
          { class: "card" },
          h("h3", { text: "What will be scanned" }),
          h(
            "div",
            { class: "scope-head" },
            h("div", {}, h("div", { class: "cost-figure small", text: included }), h("div", { class: "muted", text: "files to analyse" })),
            h("div", {}, h("div", { class: "cost-figure small", text: leftOut }), h("div", { class: "muted", text: "files left out" })),
            h("div", { class: "grow" }, h("div", { class: "badges" }, stacks.length ? stacks.map((s) => h("span", { class: "badge", text: s })) : h("span", { class: "muted", text: "No language detected" })), h("div", { class: "muted", text: aset.mode === "incremental" ? `Changed files only (${aset.changed_files} changed since the last scan)` : "Full scan of the project" })),
          ),
          h("div", { class: "split-bar" }, part("in", allFiles ? included / allFiles : 0, `${included} analysed`), part("out", allFiles ? leftOut / allFiles : 0, `${leftOut} left out`)),
          excluded.length
            ? h("div", { class: "reasons" }, h("span", { class: "muted", text: "Left out:" }), excluded.map(([reason, n]) => h("span", { class: "reason", text: `${n} ${REASON_LABELS[reason] || reason}` })))
            : null,
        ),
        // egress
        h(
          "section",
          { class: "card" },
          h("h3", { text: "What will leave this computer" }),
          facts,
          h("details", { class: "notice" }, h("summary", { text: "Show the full notice" }), notice),
        ),
      ),
      // start
      h(
        "aside",
        { class: "estimate-side" },
        h(
          "div",
          { class: "card start-card" },
          h("h3", { text: "Ready?" }),
          h("div", { class: "field" }, h("label", { text: "Spending limit in USD" }), budgetInput),
          overNote,
          proceedRow,
          message,
          start,
          h("a", { class: "btn ghost wide", href: "#/", text: "Not now" }),
          h("ul", { class: "assure" }, h("li", { text: "Nothing is charged until you press Start." }), h("li", { text: "You can stop the scan at any time and resume later." }), h("li", { text: "You approve or reject every finding before the report." })),
        ),
      ),
    ),
  );
  refresh();
  budgetInput.addEventListener("input", () => {
    const figure = root.querySelector(".cost-limit .cost-figure");
    if (figure) figure.textContent = money(budgetInput.value || 0);
  });
  return () => {};
}
