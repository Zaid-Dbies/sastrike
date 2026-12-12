// How a finding is shown, shared by the live view, the review screen and the results screen.

import { h } from "/static/dom.js";

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];

export function severityOf(f) {
  const s = String(f.severity || "").toLowerCase();
  return SEVERITIES.includes(s) ? s : "info";
}

export function locationOf(f) {
  return f.location ? `${f.location.path}:${f.location.start_line}` : "?";
}

export function isPending(f) {
  return f.status === "validated" && !f.duplicate_of;
}

export function verdictFor(f) {
  const auditVerdict = f.extra && f.extra.audit_verdict;
  if (f.status === "approved" || f.status === "confirmed-dynamic") return "true_positive";
  if (f.status === "rejected" || f.status === "false-positive-dynamic") return "false_positive";
  if (auditVerdict) return auditVerdict;
  if (f.status === "validated") return "true_positive";
  return "unverified";
}

function memoryOf(f) {
  const kb = f.extra && f.extra.kb;
  return kb && kb.state ? kb : null;
}

// Mirrors sastrike/kb/labels.py memory_label: keep the wording the same.
export function memoryLabel(f) {
  const kb = memoryOf(f);
  if (!kb) return "";
  const date = kb.decided_at ? String(kb.decided_at).slice(0, 10) : "an earlier date";
  switch (kb.state) {
    case "confirmed":
      return `confirmed by you on ${date}`;
    case "rejected_code_changed":
      return `you rejected this on ${date}, but the code has changed since`;
    case "rejected_unverified":
      return `you rejected this on ${date}; Sastrike could not verify whether the code changed`;
    default:
      return "";
  }
}

export function hiddenByMemory(findings) {
  let hidden = 0;
  for (const f of findings) {
    const kb = memoryOf(f);
    if (f.status === "rejected" && kb && kb.state === "hidden") hidden += 1;
  }
  return hidden;
}

export function hiddenNote(findings) {
  const hidden = hiddenByMemory(findings);
  if (!hidden) return null;
  return h("p", { class: "muted", text: `${hidden} hidden by memory (you rejected before, code unchanged)` });
}

export function sevBadge(f) {
  const s = severityOf(f);
  return h("span", { class: `sev ${s}`, text: s });
}

// Plain words for the internal status names.
const STATUS_LABELS = {
  awaiting_consent: "ready to start",
  created: "new",
  estimating: "estimating",
  running: "running",
  paused: "paused",
  completed: "completed",
  failed: "failed",
};

export function statusPill(status) {
  const key = String(status || "");
  return h("span", { class: `pill ${key.replace(/[^a-z_-]/gi, "")}`, text: STATUS_LABELS[key] || key || "?" });
}

function enginesFor(f) {
  const set = new Set();
  if (f.engine) set.add(f.engine);
  for (const e of f.corroborated_by || []) set.add(e);
  return Array.from(set).sort().join(", ");
}

// A snippet that is nothing but a redaction marker (a lockfile line that was never read) tells the
// reader nothing, so it is left out.
function showSnippet(snippet) {
  return !!snippet && !/^\s*<REDACTED:[^>]*>\s*$/.test(snippet);
}

// A long explanation (dependency advisories run to many paragraphs) is folded: the first lines show,
// the rest opens on click, so one finding does not push the next ones off the screen.
function whyNode(why) {
  if (!why) return null;
  if (why.length <= 420) return h("p", { class: "why", text: why });
  const cut = why.slice(0, 300);
  const short = cut.slice(0, Math.max(cut.lastIndexOf(" "), 200));
  return h("details", { class: "why-more" }, h("summary", {}, h("span", { class: "why", text: `${short}… ` }), h("span", { class: "more", text: "Read more" })), h("p", { class: "why", text: why }));
}

// One finding with its details. `actions` is an optional node (the Approve / Reject buttons).
export function findingCard(f, actions) {
  const label = memoryLabel(f);
  const why = f.description || f.rationale || (f.extra && f.extra.audit_rationale) || "";
  return h(
    "div",
    { class: "finding" },
    h(
      "div",
      { class: "head" },
      sevBadge(f),
      h("span", { class: "title", text: f.title || f.rule_id || "(untitled)" }),
      h("span", { class: "mono muted", text: locationOf(f) }),
      statusPill(f.status),
      label ? h("span", { class: "pill", text: label }) : null,
      actions ? h("span", { class: "actions" }, actions) : null,
    ),
    showSnippet(f.snippet) ? h("pre", { class: "snippet", text: f.snippet }) : null,
    whyNode(why),
    h(
      "p",
      { class: "muted" },
      [f.category, f.cwe, f.confidence ? `confidence ${f.confidence}` : "", enginesFor(f)].filter(Boolean).join(" · "),
    ),
  );
}

export function countBy(findings, keyFn) {
  const counts = new Map();
  for (const f of findings) counts.set(keyFn(f), (counts.get(keyFn(f)) || 0) + 1);
  return counts;
}

export function enginesOf(f) {
  return new Set([f.engine, ...(f.corroborated_by || [])].filter(Boolean));
}

// One entry per bug: records that share a fingerprint (two engines, one bug) are merged, and the entry
// lists every engine that reported it.
export function mergeByFingerprint(findings, options = {}) {
  const byFp = new Map();
  for (const f of findings) {
    if (f.duplicate_of || f.status === "dropped") continue;
    if (!options.keepRejected && f.status === "rejected") continue;
    const key = f.fingerprint || f.id;
    const seen = byFp.get(key);
    if (!seen) {
      byFp.set(key, { ...f, corroborated_by: Array.from(enginesOf(f)) });
    } else {
      const engines = new Set([...enginesOf(seen), ...enginesOf(f)]);
      const keep = f.status === "approved" && seen.status !== "approved" ? f : seen;
      byFp.set(key, { ...keep, corroborated_by: Array.from(engines) });
    }
  }
  return Array.from(byFp.values());
}

export function kindOf(f) {
  const engines = enginesOf(f);
  if (engines.has("sca")) return "deps";
  if (engines.has("secrets")) return "secrets";
  return "code";
}

export function severityCounts(findings) {
  const by = countBy(findings, severityOf);
  return Object.fromEntries(SEVERITIES.map((s) => [s, by.get(s) || 0]));
}

const ORDER = Object.fromEntries(SEVERITIES.map((s, i) => [s, i]));
export function bySeverity(a, b) {
  return ORDER[severityOf(a)] - ORDER[severityOf(b)];
}
