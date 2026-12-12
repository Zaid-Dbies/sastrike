// Live scan: everything here is derived from the run's event stream (history replay, then live
// events), the same feed any other front end would use.

import * as api from "/static/api.js";
import { errorBox, explain, h, money, replace } from "/static/dom.js";
import { SEVERITIES, bySeverity, findingCard, hiddenNote, kindOf, mergeByFingerprint, severityCounts, statusPill } from "/static/findings.js";
import { severityBar } from "/static/home.js";

// The step names the pipeline reports, in order. Two internal steps have no box of their own.
const PHASES = ["analysis-set", "estimate", "consent", "redaction", "engine", "validation", "ai-sast", "audit", "approval", "report"];
const PHASE_ALIAS = { "carry-forward": "validation", "agents-noop": "report" };
const LOG_LIMIT = 200;

export function newRunState() {
  return {
    status: "created",
    phase: null,
    pausedReason: null,
    budget: { spent: 0, estimate: 0, budget: 0 },
    agents: new Map(),
    tasks: new Map(),
    findings: new Map(),
    spendByAgent: new Map(),
    donePhases: new Set(),
    skippedPhases: new Set(),
    log: [],
    approval: null,
    failure: null,
    startedAt: null,
    phaseStartedAt: null,
  };
}

export function applyEvent(state, evt) {
  const { kind, agent, ts } = evt;
  const payload = evt.payload || {};
  if (!state.startedAt && ts) state.startedAt = ts;
  switch (kind) {
    case "run.created":
      state.budget.budget = payload.budget_usd;
      break;
    case "run.started":
    case "run.resumed":
      state.status = "running";
      state.pausedReason = null;
      break;
    case "run.estimated":
      state.budget.estimate = payload.total_usd;
      state.budget.budget = payload.budget_usd;
      break;
    case "run.paused":
      state.status = "paused";
      state.pausedReason = payload.reason || null;
      break;
    case "run.completed":
      state.status = "completed";
      break;
    case "run.failed":
      state.status = "failed";
      state.failure = payload.reason || null;
      break;
    case "phase.started":
      state.phase = PHASE_ALIAS[payload.phase] || payload.phase;
      state.phaseStartedAt = ts || null;
      break;
    case "phase.completed": {
      const name = PHASE_ALIAS[payload.phase] || payload.phase;
      if (!name) break;
      if (payload.skipped) state.skippedPhases.add(name);
      else state.donePhases.add(name);
      break;
    }
    case "agent.spawned":
      state.agents.set(agent, { name: agent, role: payload.role, model: payload.model, status: "idle" });
      break;
    case "agent.status": {
      const a = state.agents.get(agent) || { name: agent, role: "?", model: "?" };
      a.status = payload.status;
      if (payload.task) a.task = payload.task;
      state.agents.set(agent, a);
      break;
    }
    case "agent.done": {
      const a = state.agents.get(agent);
      if (a) a.status = "done";
      break;
    }
    case "task.created":
      state.tasks.set(payload.task_id, { id: payload.task_id, agent, status: "created" });
      break;
    case "task.assigned":
    case "task.completed":
    case "task.failed": {
      const t = state.tasks.get(payload.task_id);
      if (t) t.status = kind.slice(5);
      break;
    }
    case "finding.emitted":
    case "finding.updated":
      state.findings.set(payload.fingerprint || payload.id, payload);
      break;
    case "approval.requested":
      state.approval = payload.approval_id;
      break;
    case "approval.resolved":
      state.approval = null;
      break;
    case "cost.charged":
      state.spendByAgent.set(payload.agent, (state.spendByAgent.get(payload.agent) || 0) + payload.usd);
      state.budget.spent += payload.usd;
      break;
    default:
      break;
  }
  if (kind === "log" || kind === "notification" || kind.startsWith("phase.") || kind.startsWith("run.")) {
    state.log.push(`${ts || ""}  ${kind}  ${payload.phase || payload.reason || payload.message || ""}`);
    if (state.log.length > LOG_LIMIT) state.log.shift();
  }
}

// Opens the run's event feed. `onChange(state, ended)` is called after the history and after each event.
export function openFeed(runId, onChange) {
  const state = newRunState();
  let closed = false;
  const socket = new WebSocket(api.wsUrl(runId));
  socket.onmessage = (msg) => {
    const data = JSON.parse(msg.data);
    if (data.type === "history") {
      for (const evt of data.events) applyEvent(state, evt);
      onChange(state, false);
    } else if (data.type === "event") {
      applyEvent(state, data.event);
      onChange(state, false);
    } else if (data.type === "end") {
      onChange(state, true);
    }
  };
  socket.onclose = () => {
    if (!closed) onChange(state, true);
  };
  return {
    state,
    close() {
      closed = true;
      try {
        socket.close();
      } catch (err) {
        /* already closed */
      }
    },
  };
}

const PHASE_LABELS = {
  "analysis-set": "Choose files",
  estimate: "Estimate",
  consent: "Consent",
  redaction: "Hide secrets",
  engine: "Run engines",
  validation: "Check findings",
  "ai-sast": "AI review",
  audit: "Audit",
  approval: "Your review",
  report: "Report",
};

function duration(fromIso) {
  if (!fromIso) return "";
  const seconds = Math.max(0, Math.floor((Date.now() - new Date(fromIso).getTime()) / 1000));
  const m = Math.floor(seconds / 60);
  const sPart = String(seconds % 60).padStart(2, "0");
  return m >= 60 ? `${Math.floor(m / 60)}h ${String(m % 60).padStart(2, "0")}m` : `${m}:${sPart}`;
}

// "slice Sweep batch 0: unreached sinks (1/2)" -> {text, done, total}
function progressOf(task) {
  const match = /\((\d+)\/(\d+)\)\s*(done)?\s*$/.exec(task || "");
  if (!match) return null;
  const n = Number(match[1]);
  const total = Number(match[2]);
  return { done: match[3] ? n : Math.max(0, n - 1), total };
}

// `onMoved()` asks the router to look at the run again (it finished, or it now needs a review).
// `onResumed()` reopens this screen after a resume: the resumed run has a new event feed.
export function mount(root, { runId, data, onMoved, onResumed }) {
  const manifest = data.manifest || {};
  const body = h("div", {});
  const message = h("div", {});
  const control = api.isControl();
  let moved = false;
  let latest = null;
  let frame = 0;
  let logOpen = false;
  let showAll = false;

  const stop = h("button", { class: "danger", text: "Stop scan" });
  stop.addEventListener("click", async () => {
    stop.disabled = true;
    try {
      await api.post(`/api/runs/${runId}/stop`);
    } catch (err) {
      replace(message, errorBox(explain(err)));
      stop.disabled = false;
    }
  });

  function resumePanel(state) {
    const budget = state.budget.budget || manifest.budget_usd || 0;
    const input = h("input", { type: "number", min: "0.5", max: "1000", step: "0.5", value: String(budget), "aria-label": "Spending limit in USD" });
    const button = h("button", { class: "primary", text: "Resume scan" });
    button.addEventListener("click", async () => {
      button.disabled = true;
      const wanted = Number(input.value);
      const req = Number.isFinite(wanted) && wanted > 0 && wanted !== Number(budget) ? { budget_usd: wanted } : {};
      try {
        await api.post(`/api/runs/${runId}/resume`, req);
        moved = true;
        onResumed();
      } catch (err) {
        replace(message, errorBox(explain(err)));
        button.disabled = false;
      }
    });
    const why =
      state.pausedReason === "budget"
        ? `The scan reached its spending limit (${money(state.budget.spent, 4)} spent of ${money(budget)}). Raise the limit and resume.`
        : "The scan is stopped. Resuming continues from where it left off; finished steps are not repeated.";
    return h(
      "div",
      { class: "card paused" },
      h("h3", { text: "Paused" }),
      h("p", { text: why }),
      h("div", { class: "row-inline" }, h("div", { class: "field grow" }, h("label", { text: "Spending limit in USD" }), input), button),
    );
  }

  function render(state, ended) {
    if (moved) return;
    const waitingForReview = state.status === "paused" && (state.approval || state.phase === "approval");
    if (state.status === "completed" || state.status === "failed" || waitingForReview) {
      moved = true;
      onMoved();
      return;
    }
    const budget = state.budget.budget || manifest.budget_usd || 0;
    const estimate = state.budget.estimate || 0;
    const pct = budget > 0 ? Math.min(100, (state.budget.spent / budget) * 100) : 0;
    const bar = h("span", {});
    bar.style.width = `${pct}%`;
    const marker = h("i", { class: "mark", title: `estimate ${money(estimate)}` });
    marker.style.left = `${budget > 0 ? Math.min(100, (estimate / budget) * 100) : 0}%`;
    const running = state.status === "running" && !ended;
    const findings = mergeByFingerprint(Array.from(state.findings.values())).sort(bySeverity);
    const counts = severityCounts(findings);
    const kinds = { code: 0, deps: 0, secrets: 0 };
    for (const f of findings) kinds[kindOf(f)] += 1;
    const currentIndex = PHASES.indexOf(state.phase);
    const working = Array.from(state.agents.values()).filter((a) => a.status === "working");
    const active = working[0] || null;
    const progress = active ? progressOf(active.task) : null;
    const stepBar = h("span", {});
    if (progress && progress.total) stepBar.style.width = `${Math.min(100, (progress.done / progress.total) * 100)}%`;
    const visible = showAll ? findings : findings.filter((f) => kindOf(f) === "code").slice(0, 12);

    const logBox = h("details", { class: "log-box" }, h("summary", { text: `Activity log (${state.log.length})` }), h("pre", { class: "log", text: state.log.join("\n") }));
    logBox.open = logOpen;
    logBox.addEventListener("toggle", () => {
      logOpen = logBox.open;
    });

    replace(
      body,
      h(
        "ol",
        { class: "stepper" },
        PHASES.map((p, i) => {
          const now = state.phase === p && running;
          const skipped = !now && state.skippedPhases.has(p) && !state.donePhases.has(p);
          const done = !now && !skipped && (state.donePhases.has(p) || i < currentIndex);
          const cls = now ? "now" : skipped ? "skipped" : done ? "done" : "";
          const label = skipped ? `${PHASE_LABELS[p] || p} (skipped)` : PHASE_LABELS[p] || p;
          return h("li", { class: cls }, h("span", { class: "dot", text: done ? "✓" : skipped ? "–" : String(i + 1) }), h("span", { class: "lbl", text: label }));
        }),
      ),
      state.status === "paused" && control ? resumePanel(state) : null,
      ended && state.status === "running"
        ? h("div", { class: "note attention", text: "This scan is not running in this server. If it was interrupted, resume it from here." })
        : null,
      ended && state.status === "running" && control ? resumePanel(state) : null,
      h(
        "div",
        { class: "grid-2" },
        h(
          "div",
          { class: "card" },
          h("h3", { text: "Right now" }),
          running
            ? [
                h("div", { class: "now-line" }, h("span", { class: "pulse", "aria-hidden": "true" }), h("strong", { text: PHASE_LABELS[state.phase] || state.phase || "Starting" }), h("span", { class: "muted", text: `· ${duration(state.phaseStartedAt)} in this step` })),
                active ? h("p", { class: "muted", text: `${active.name}: ${active.task || "working"}` }) : h("p", { class: "muted", text: "Waiting for the next step to start." }),
                progress ? h("div", { class: "budget thin" }, stepBar) : null,
                progress ? h("p", { class: "muted", text: `${progress.done} of ${progress.total} parts finished` }) : null,
                state.phase === "ai-sast" || state.phase === "audit"
                  ? h("p", { class: "muted", text: "A single model answer can take a few minutes. The spend below moves when an answer arrives." })
                  : null,
              ]
            : h("p", { class: "muted", text: state.status === "paused" ? "Paused." : "Not running." }),
          h("p", { class: "muted", text: `Total time: ${duration(state.startedAt)}` }),
        ),
        h(
          "div",
          { class: "card" },
          h("h3", { text: "Spend" }),
          h("div", { class: "big-money" }, h("span", { text: money(state.budget.spent) }), h("span", { class: "muted", text: ` of ${money(budget)} limit` })),
          h("div", { class: `budget tall${state.budget.spent > budget ? " over" : ""}` }, bar, estimate ? marker : null),
          h("p", { class: "muted", text: estimate ? `Estimated ${money(estimate)} for the whole scan. The scan pauses at the limit.` : "The scan pauses at the limit." }),
          state.spendByAgent.size
            ? h("dl", { class: "kv" }, Array.from(state.spendByAgent.entries()).map(([name, usd]) => [h("dt", { text: name }), h("dd", { text: money(usd, 4) })]))
            : null,
        ),
      ),
      h(
        "div",
        { class: "card" },
        h("h3", { text: `Findings so far (${findings.length})` }),
        h("div", { class: "stats compact" }, SEVERITIES.map((s) => h("div", { class: "stat" }, h("div", { class: `n ${s}`, text: counts[s] }), h("div", { class: "l", text: s })))),
        severityBar(counts),
        h("p", { class: "muted", text: `${kinds.code} in code · ${kinds.deps} vulnerable dependencies · ${kinds.secrets} secrets` }),
        hiddenNote(Array.from(state.findings.values())),
        visible.length ? visible.map((f) => findingCard(f)) : h("p", { class: "empty", text: findings.length ? "No code findings yet." : "No findings yet." }),
        findings.length > visible.length || showAll
          ? h("button", {
              class: "ghost",
              text: showAll ? "Show the top code findings only" : `Show all ${findings.length}`,
              onclick: () => {
                showAll = !showAll;
                render(state, ended);
              },
            })
          : null,
      ),
      logBox,
    );
    stop.classList.toggle("hidden", !(running && control));
  }

  // Events can arrive many times a second; draw at most once per frame, and keep the clock moving.
  function schedule(state, ended) {
    latest = [state, ended];
    if (frame) return;
    frame = requestAnimationFrame(() => {
      frame = 0;
      if (latest) render(latest[0], latest[1]);
    });
  }

  replace(
    root,
    h("div", { class: "row-inline spread" }, h("h2", { text: `Scanning ${manifest.target_name || ""}` }), stop),
    h("p", { class: "sub mono", text: runId }),
    message,
    body,
  );
  const feed = openFeed(runId, schedule);
  const clock = setInterval(() => {
    if (latest && !moved && !document.querySelector(".card.paused input:focus")) schedule(latest[0], latest[1]);
  }, 5000);
  return () => {
    clearInterval(clock);
    if (frame) cancelAnimationFrame(frame);
    feed.close();
  };
}
