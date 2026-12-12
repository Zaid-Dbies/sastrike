// Review: the scan has paused and waits for you to approve or reject each finding.

import * as api from "/static/api.js";
import { errorBox, explain, h, replace } from "/static/dom.js";
import { SEVERITIES, bySeverity, enginesOf, findingCard, hiddenNote, isPending, kindOf, mergeByFingerprint, severityCounts, severityOf } from "/static/findings.js";
import { severityBar } from "/static/home.js";

const TABS = [
  ["code", "Code findings"],
  ["deps", "Dependencies"],
  ["secrets", "Secrets"],
];

export function mount(root, { runId, data, onMoved }) {
  const manifest = data.manifest || {};
  const message = h("div", {});
  const body = h("div", {}, h("p", { class: "muted", text: "Loading findings…" }));
  let approvalId = null;
  let busy = false;
  let tab = "code";
  let severity = "";
  let total = 0; // how many were waiting when the screen opened
  let pending = [];
  let all = [];

  function showError(text) {
    replace(message, text ? errorBox(text) : null);
  }

  async function decide(decisions, allTruePositives) {
    if (busy || !approvalId) return;
    busy = true;
    showError("");
    try {
      const result = await api.post(`/api/runs/${runId}/approvals/${approvalId}`, {
        decisions: decisions || {},
        all_true_positives: !!allTruePositives,
      });
      if (result.resolved) {
        onMoved(true); // nothing left to decide: the server carries on to the report
        return;
      }
      const left = new Set(result.pending || []);
      pending = pending.filter((f) => left.has(f.fingerprint));
      draw();
    } catch (err) {
      showError(`The decision was not saved: ${explain(err)}`);
    } finally {
      busy = false;
    }
  }

  function decideMany(findings, decision) {
    return decide(Object.fromEntries(findings.map((f) => [f.fingerprint, decision])), false);
  }

  function draw() {
    if (!approvalId || !pending.length) {
      replace(body, h("div", { class: "card" }, h("p", { text: "Nothing is waiting for a decision." }), h("button", { class: "primary", text: "Continue", onclick: () => onMoved(true) })));
      return;
    }
    const byTab = { code: [], deps: [], secrets: [] };
    for (const f of pending) byTab[kindOf(f)].push(f);
    if (!byTab[tab].length) tab = TABS.map(([key]) => key).find((key) => byTab[key].length) || "code";
    const inTab = byTab[tab];
    const shown = inTab.filter((f) => !severity || severityOf(f) === severity);
    const decided = total - pending.length;
    const progress = h("span", {});
    progress.style.width = `${total ? (decided / total) * 100 : 0}%`;

    const tabBar = h(
      "div",
      { class: "tabs", role: "tablist" },
      TABS.map(([key, label]) =>
        h(
          "button",
          {
            class: `tab${key === tab ? " active" : ""}`,
            role: "tab",
            disabled: !byTab[key].length,
            onclick: () => {
              tab = key;
              severity = "";
              draw();
            },
          },
          label,
          h("span", { class: "count", text: byTab[key].length }),
        ),
      ),
    );
    const severityFilter = h("select", { "aria-label": "Filter by severity" }, h("option", { value: "", text: "All severities" }), SEVERITIES.map((s) => h("option", { value: s, text: s, selected: s === severity })));
    severityFilter.addEventListener("input", () => {
      severity = severityFilter.value;
      draw();
    });

    const cards = shown.slice(0, 100).map((f) => {
      const engines = Array.from(enginesOf(f));
      const agreed = engines.length > 1 ? h("span", { class: "pill agreed", text: `${engines.length} engines agree` }) : null;
      const card = findingCard(f, [
        h("button", { class: "ok", text: "Approve", onclick: () => decide({ [f.fingerprint]: "approve" }, false) }),
        h("button", { class: "danger", text: "Reject", onclick: () => decide({ [f.fingerprint]: "reject" }, false) }),
      ]);
      if (agreed) card.querySelector(".head").insertBefore(agreed, card.querySelector(".actions"));
      return card;
    });

    replace(
      body,
      h(
        "div",
        { class: "card review-bar" },
        h(
          "div",
          { class: "grow" },
          h("div", { class: "big-money" }, h("span", { text: pending.length }), h("span", { class: "muted", text: ` of ${total} still to decide` })),
          h("div", { class: "budget tall ok-bar" }, progress),
          severityBar(severityCounts(pending)),
        ),
        h(
          "div",
          { class: "review-actions" },
          h("button", { class: "primary", text: `Approve all ${pending.length} as true positives`, onclick: () => decide({}, true) }),
          h("span", { class: "muted", text: "Reject the wrong ones first, then approve the rest." }),
        ),
      ),
      tabBar,
      h(
        "div",
        { class: "row-inline filters" },
        severityFilter,
        h("button", { class: "ok", text: `Approve these ${shown.length}`, disabled: !shown.length, onclick: () => decideMany(shown, "approve") }),
        h("button", { class: "danger", text: `Reject these ${shown.length}`, disabled: !shown.length, onclick: () => decideMany(shown, "reject") }),
      ),
      tab === "deps"
        ? h("p", { class: "muted", text: "These come from a public vulnerability database and are matched to the package versions in your lockfiles. They are usually right; approving them in one go is reasonable." })
        : null,
      hiddenNote(all),
      h("div", { class: "card" }, cards.length ? cards : h("p", { class: "empty", text: "Nothing here matches the filter." })),
      shown.length > 100 ? h("p", { class: "muted", text: `Showing the first 100 of ${shown.length}. Decide these, or use the buttons above for all of them.` }) : null,
    );
  }

  async function load() {
    let remaining;
    try {
      const [approval, findings] = await Promise.all([api.get(`/api/runs/${runId}/approval`), api.get(`/api/runs/${runId}/findings`)]);
      approvalId = approval.resolved ? null : approval.approval_id;
      remaining = new Set(approval.remaining || []);
      all = findings;
    } catch (err) {
      replace(body, errorBox(explain(err)));
      return;
    }
    // One card per bug still waiting, with every engine that reported it.
    pending = mergeByFingerprint(all.filter((f) => remaining.has(f.fingerprint) && (isPending(f) || f.status === "validated")), { keepRejected: true })
      .filter((f) => remaining.has(f.fingerprint))
      .sort(bySeverity);
    total = Math.max(total, pending.length);
    draw();
  }

  replace(
    root,
    h("h2", { text: `Review findings for ${manifest.target_name || ""}` }),
    h("p", { class: "sub", text: "Approve what is real, reject what is not. Your decisions are remembered for later scans." }),
    message,
    body,
  );
  load();
  return () => {};
}
