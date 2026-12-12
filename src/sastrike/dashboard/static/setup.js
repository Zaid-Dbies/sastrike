// Setup: is there an API key, are the scanner engines installed, is Docker running.

import * as api from "/static/api.js";
import { errorBox, explain, h, replace } from "/static/dom.js";

// Which language each engine serves. Engines not listed are shown under "Other".
const GROUPS = [
  ["All languages", ["opengrep", "sca", "treesitter"], "Rules, vulnerable dependencies and a basic code map."],
  ["PHP and Laravel", ["php_parser", "laravel", "blade", "psalm", "phpstan", "progpilot"], "Routes, data flows and type checks. These run inside Docker."],
  ["Python", ["python_ast", "bandit"], "Routes for Flask and Django, and common Python mistakes."],
  ["JavaScript and TypeScript", ["tsapi"], "Routes and data flows for Node and React."],
];

function line(ok, title, detail, fix) {
  return h(
    "li",
    {},
    h("span", { class: `mark ${ok ? "good" : "bad"}`, text: ok ? "✓" : "✗" }),
    h(
      "div",
      {},
      h("div", { text: title }),
      detail ? h("div", { class: "muted", text: detail }) : null,
      fix ? h("div", {}, h("span", { class: "muted", text: "Fix: " }), h("code", { text: fix })) : null,
    ),
  );
}

// Engines that fail for the same reason share one line: four PHP tools all waiting on Docker is one fact.
function groupEngines(engines) {
  const groups = [];
  for (const e of engines) {
    const same = e.ok ? null : groups.find((g) => !g.ok && g.detail === e.detail && g.fix === e.fix);
    if (same) same.names.push(e.name);
    else groups.push({ ok: e.ok, names: [e.name], detail: e.detail, fix: e.fix });
  }
  return groups.sort((a, b) => Number(a.ok) - Number(b.ok));
}

export function mount(root) {
  const body = h("div", {}, h("p", { class: "muted", text: "Checking your setup…" }));
  replace(root, h("h2", { text: "Setup" }), h("p", { class: "sub", text: "What Sastrike needs before it can scan." }), body);

  async function load() {
    let state;
    try {
      state = await api.get("/api/setup");
    } catch (err) {
      replace(body, errorBox(explain(err)));
      return;
    }

    const keyInput = h("input", { type: "password", autocomplete: "off", placeholder: "Paste your OpenAI API key", "aria-label": "API key" });
    const keyMessage = h("div", {});
    const saveButton = h("button", { class: "primary", text: "Save key" });
    saveButton.addEventListener("click", async () => {
      saveButton.disabled = true;
      try {
        await api.post("/api/setup/key", { key: keyInput.value });
        keyInput.value = "";
        await load();
      } catch (err) {
        replace(keyMessage, errorBox(explain(err)));
        saveButton.disabled = false;
      }
    });

    const pingMessage = h("div", {});
    const pingButton = h("button", { text: "Check the key (costs a fraction of a cent)" });
    pingButton.addEventListener("click", async () => {
      pingButton.disabled = true;
      replace(pingMessage, h("p", { class: "muted", text: "Asking the model…" }));
      try {
        const result = await api.post("/api/setup/ping");
        replace(pingMessage, h("p", { class: result.ok ? "good" : "bad", text: result.detail }));
      } catch (err) {
        replace(pingMessage, errorBox(explain(err)));
      }
      pingButton.disabled = false;
    });

    const keyText = {
      missing: "No API key yet. Scans cannot start without one.",
      env_file: "An API key is saved in Sastrike's .env file.",
      shell: "The API key comes from your shell environment (OPENAI_API_KEY). Change it there.",
    }[state.key];
    const hasKey = state.key !== "missing";

    const engines = state.engines || [];
    const byName = new Map(engines.map((e) => [e.name, e]));
    const used = new Set();
    const languageCards = GROUPS.map(([title, names, what]) => {
      const mine = names.map((n) => byName.get(n)).filter(Boolean);
      if (!mine.length) return null;
      mine.forEach((e) => used.add(e.name));
      const ok = mine.filter((e) => e.ok).length;
      const all = ok === mine.length;
      const none = ok === 0;
      return h(
        "div",
        { class: `lang-card ${all ? "is-ready" : none ? "is-off" : "is-partial"}` },
        h("div", { class: "lang-top" }, h("strong", { text: title }), h("span", { class: `pill ${all ? "completed" : none ? "failed" : "paused"}`, text: all ? "ready" : none ? "not ready" : `${ok} of ${mine.length} ready` })),
        h("p", { class: "muted", text: what }),
        h("ul", { class: "checklist small" }, groupEngines(mine).map((g) => line(g.ok, g.names.join(", "), g.detail, g.fix))),
      );
    });
    const others = engines.filter((e) => !used.has(e.name));
    const ready = [hasKey, engines.some((e) => e.ok), state.docker.ok];
    const readyCount = ready.filter(Boolean).length;
    const progress = h("span", {});
    progress.style.width = `${(readyCount / ready.length) * 100}%`;

    const recheck = h("button", { text: "Check again" });
    recheck.addEventListener("click", () => {
      recheck.disabled = true;
      load();
    });

    replace(
      body,
      h(
        "div",
        { class: "card setup-head" },
        h("div", { class: "grow" }, h("div", { class: "big-money" }, h("span", { text: `${readyCount} of ${ready.length}` }), h("span", { class: "muted", text: " ready" })), h("div", { class: "budget tall ok-bar" }, progress), h("p", { class: "muted", text: hasKey ? (state.docker.ok ? "Everything is set. You can scan any supported project." : "You can scan Python and JavaScript projects now. Start Docker to scan PHP.") : "Add an API key to start scanning." })),
        h("div", { class: "row-inline" }, recheck, state.ready ? h("a", { class: "btn primary", href: "#/new", text: "Start a scan →" }) : null),
      ),
      h(
        "div",
        { class: "grid-2" },
        h(
          "div",
          { class: `card ${hasKey ? "" : "needs"}` },
          h("h3", { text: "API key" }),
          h("ul", { class: "checklist" }, line(hasKey, keyText, "The key is stored on this computer and is never shown again.")),
          state.key === "shell" ? null : h("div", { class: "row-inline" }, keyInput, saveButton),
          keyMessage,
          hasKey ? h("div", { class: "row-inline" }, pingButton) : null,
          pingMessage,
        ),
        h(
          "div",
          { class: `card ${state.docker.ok ? "" : "needs"}` },
          h("h3", { text: "Docker" }),
          h("ul", { class: "checklist" }, line(state.docker.ok, state.docker.ok ? "Docker is running" : "Docker is not available", state.docker.ok ? "" : state.docker.detail)),
          h("p", { class: "muted", text: "Needed only for PHP projects and live checks. PHP code is analysed inside a container so that nothing from the project runs on your machine." }),
        ),
      ),
      h("h3", { class: "section-title", text: "Scanner engines by language" }),
      h("div", { class: "lang-grid" }, languageCards),
      others.length ? h("div", { class: "card" }, h("h3", { text: "Other engines" }), h("ul", { class: "checklist" }, groupEngines(others).map((g) => line(g.ok, g.names.join(", "), g.detail, g.fix)))) : null,
      h("p", { class: "muted", text: "A missing engine lowers coverage for its language. It does not block a scan." }),
    );
  }

  load();
  return () => {};
}
