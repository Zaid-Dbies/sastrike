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

    // Which AI service, which model, and its key. An older server sends no provider list: then only
    // the key box is shown, as before.
    const providers = state.providers || [];
    const byProvider = new Map(providers.map((p) => [p.name, p]));
    const providerSelect = providers.length
      ? h("select", { "aria-label": "AI provider", disabled: !!state.provider_locked }, providers.map((p) => h("option", { value: p.name, text: p.label, selected: p.name === state.provider })))
      : null;
    const modelList = h("datalist", { id: "model-names" });
    const modelInput = h("input", { type: "text", autocomplete: "off", spellcheck: "false", list: "model-names", "aria-label": "Model", value: state.model || "", disabled: !!state.model_locked });
    const keyInput = h("input", { type: "password", autocomplete: "off", "aria-label": "API key" });
    const choiceHint = h("p", { class: "muted" });
    const chosen = () => (providerSelect ? byProvider.get(providerSelect.value) : null);
    function showChoice() {
      const p = chosen();
      if (!p) {
        keyInput.placeholder = "Paste your OpenAI API key";
        return;
      }
      replace(modelList, p.models.map((m) => h("option", { value: m })));
      modelInput.placeholder = p.needs_model ? "Model name (needed), as the provider lists it" : "Model (optional), for example " + (p.models[0] || "");
      keyInput.placeholder = p.key === "missing" ? `Paste your ${p.label} API key` : p.key === "shell" ? `Key comes from your shell (${p.key_env})` : "Key saved. Paste a new one to replace it";
      keyInput.disabled = p.key === "shell";
      choiceHint.textContent = p.needs_model
        ? `${p.label} has no built-in model list, so type the model to use. Your code goes to ${p.host}.`
        : `Leave the model empty to use the recommended ones (${p.models.join(", ")}), or type one model to use it for every step. Your code goes to ${p.host}.`;
    }
    if (providerSelect) {
      providerSelect.addEventListener("change", () => {
        if (!state.model_locked) modelInput.value = providerSelect.value === state.provider ? state.model || "" : "";
        showChoice();
      });
    }
    showChoice();

    const keyMessage = h("div", {});
    const saveButton = h("button", { class: "primary", text: providers.length ? "Save" : "Save key" });
    saveButton.addEventListener("click", async () => {
      saveButton.disabled = true;
      try {
        const body = { key: keyInput.value };
        if (providerSelect) {
          body.provider = providerSelect.value;
          body.model = modelInput.value.trim();
        }
        await api.post("/api/setup/key", body);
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

    const who = state.provider_label ? `${state.provider_label} ` : "";
    const keyText = {
      missing: `No ${who}API key yet. Scans cannot start without one.`,
      env_file: `${who ? who + "API key" : "An API key"} is saved in Sastrike's .env file.`,
      shell: `The ${who}API key comes from your shell environment (${state.key_env || "OPENAI_API_KEY"}). Change it there.`,
    }[state.key];
    const hasKey = state.key !== "missing";
    const modelsInUse = state.models_in_use || [];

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
          h("h3", { text: providers.length ? "AI model and key" : "API key" }),
          h(
            "ul",
            { class: "checklist" },
            line(hasKey, keyText, "The key is stored on this computer and is never shown again."),
            state.model_problem ? line(false, state.model_problem, "") : modelsInUse.length ? line(true, modelsInUse.length === 1 ? `Model: ${modelsInUse[0]}` : `Models: ${modelsInUse.join(", ")}`, state.price_note || "") : null,
          ),
          providerSelect ? h("div", { class: "row-inline" }, providerSelect, modelInput, modelList) : null,
          providerSelect ? choiceHint : null,
          state.provider_locked ? h("p", { class: "muted", text: "The provider is set in your shell environment (SASTRIKE_PROVIDER). Change it there." }) : null,
          state.model_locked ? h("p", { class: "muted", text: "The model is set in your shell environment (SASTRIKE_MODEL). Change it there." }) : null,
          state.provider_note ? h("p", { class: "bad", text: state.provider_note }) : null,
          !providerSelect && state.key === "shell" ? null : h("div", { class: "row-inline" }, keyInput, saveButton),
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
