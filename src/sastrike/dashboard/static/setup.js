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

    // Optional: the user's own price for the model they named, and a model for the Auditor alone.
    // Prices are in US dollars per million tokens, the way providers list them.
    const shown = (value) => (value === null || value === undefined ? "" : String(value));
    const priceBox = (label, value) => h("input", { type: "number", min: "0", step: "any", inputmode: "decimal", class: "price-input", placeholder: "0.00", "aria-label": label, value: shown(value) });
    const priceBoxes = (saved, whose) => {
      const p = saved || {};
      return [priceBox(`${whose}: input price`, p.input), priceBox(`${whose}: output price`, p.output), priceBox(`${whose}: cached input price (optional)`, p.cached_input)];
    };
    const prices = priceBoxes(state.price, "Model");
    const auditorInput = h("input", { id: "auditor-model", type: "text", autocomplete: "off", spellcheck: "false", list: "model-names", "aria-label": "Auditor model", placeholder: "Same model as the other steps", value: state.auditor_model || "", disabled: !!state.auditor_model_locked });
    const auditorPrices = priceBoxes(state.auditor_price, "Auditor model");
    const PRICE_PARTS = ["Input", "Output", "Cached input (optional)"];
    const priceGroup = (title, boxes) =>
      h(
        "div",
        { class: "price-group" },
        h("div", { class: "price-title", text: `${title}, in US dollars per million tokens` }),
        h("div", { class: "price-row" }, boxes.map((box, i) => h("label", { class: "price-cell" }, h("span", { class: "muted", text: PRICE_PARTS[i] }), box))),
      );
    // A price belongs to a named model. While its model box is empty the boxes are switched off.
    // Only `disabled` changes here: nothing is rebuilt while someone is typing.
    function showPriceBoxes() {
      for (const box of prices) box.disabled = modelInput.value.trim() === "";
      for (const box of auditorPrices) box.disabled = auditorInput.value.trim() === "";
    }
    modelInput.addEventListener("input", showPriceBoxes);
    auditorInput.addEventListener("input", showPriceBoxes);
    const priceOf = (boxes) => {
      const [input, output, cached] = boxes.map((box) => (box.disabled || box.value.trim() === "" ? null : Number(box.value)));
      return input === null && output === null && cached === null ? null : { input, output, cached_input: cached };
    };
    const restore = (boxes, saved) => {
      const p = saved || {};
      [p.input, p.output, p.cached_input].forEach((value, i) => {
        boxes[i].value = shown(value);
      });
    };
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
        const same = providerSelect.value === state.provider;
        if (!state.model_locked) modelInput.value = same ? state.model || "" : "";
        // A model name and its price belong to the provider they were saved for.
        if (!state.auditor_model_locked) auditorInput.value = same ? state.auditor_model || "" : "";
        restore(prices, same ? state.price : null);
        restore(auditorPrices, same ? state.auditor_price : null);
        showPriceBoxes();
        showChoice();
      });
    }
    showChoice();
    showPriceBoxes();

    const keyMessage = h("div", {});
    const saveButton = h("button", { class: "primary", text: providers.length ? "Save" : "Save key" });
    saveButton.addEventListener("click", async () => {
      saveButton.disabled = true;
      try {
        const body = { key: keyInput.value };
        if (providerSelect) {
          body.provider = providerSelect.value;
          body.model = modelInput.value.trim();
          body.auditor_model = auditorInput.value.trim();
          body.price = priceOf(prices);
          body.auditor_price = priceOf(auditorPrices);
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
    // What a million tokens are counted at for each model in use, so the estimate can be checked.
    const priceSource = {
      yours: "Your price.",
      published: `${state.provider_label || "The service"}'s published price${state.prices_read ? `, read ${state.prices_read}` : ""}.`,
      list: "From Sastrike's price list.",
      none: 'Sastrike never makes a price up. Type what your service charges under "Your own prices" below; a scan cannot be estimated or started until then.',
    };
    const perMillion = (n) => `$${Number(Number(n).toFixed(4))}`;
    const priceLines = (state.prices_in_use || []).map((p) =>
      p.source === "none"
        ? line(false, `${p.model}: no price is known for this model`, priceSource.none)
        : line(true, `${p.model}: ${perMillion(p.input)} in, ${perMillion(p.output)} out, ${perMillion(p.cached_input)} cached, per million tokens`, priceSource[p.source] || ""),
    );
    // Open where the price is typed when one is missing: that is the next thing to do.
    const moreIsSet = !!(state.price || state.auditor_model || state.auditor_price || state.price_problem);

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
    // The first of the three is the AI model: its key, its name and a price for it. A missing
    // price blocks every scan, so it cannot count as ready.
    const modelReady = hasKey && !state.model_problem && !state.price_problem;
    const ready = [modelReady, engines.some((e) => e.ok), state.docker.ok];
    const nextStep = !hasKey
      ? "Add an API key to start scanning."
      : state.model_problem
        ? "Name the model to use to start scanning."
        : state.price_problem
          ? 'A model in use has no price yet. Type it under "Your own prices" below to start scanning.'
          : state.docker.ok
            ? "Everything is set. You can scan any supported project."
            : "You can scan Python and JavaScript projects now. Start Docker to scan PHP.";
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
        h("div", { class: "grow" }, h("div", { class: "big-money" }, h("span", { text: `${readyCount} of ${ready.length}` }), h("span", { class: "muted", text: " ready" })), h("div", { class: "budget tall ok-bar" }, progress), h("p", { class: "muted", text: nextStep })),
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
            state.model_problem ? line(false, state.model_problem, "") : modelsInUse.length ? line(true, modelsInUse.length === 1 ? `Model: ${modelsInUse[0]}` : `Models: ${modelsInUse.join(", ")}`, priceLines.length ? "" : state.price_note || "") : null,
            state.model_problem ? null : priceLines,
          ),
          providerSelect ? h("div", { class: "row-inline" }, providerSelect, modelInput, modelList) : null,
          providerSelect ? choiceHint : null,
          providerSelect
            ? h(
                "details",
                { class: "more-choice", open: moreIsSet ? "" : null },
                h("summary", { text: "Your own prices, and another model for the Auditor (optional)" }),
                priceGroup("Price of the model above", prices),
                h("p", { class: "muted", text: "Fill this in when Sastrike has no price for the model you named, or when it costs something else where you buy it (OpenRouter, for example). The estimate and the spending limit then use your numbers. Leave Cached input empty if you are not sure: it is then counted at the input price." }),
                h("div", { class: "field" }, h("label", { for: "auditor-model", text: "Auditor model" }), auditorInput),
                h("p", { class: "muted", text: "The Auditor is the second AI step: it re-checks every finding and removes false positives. Name a model here to run it on another model than the rest, from the same provider. Leave it empty to use the same one." }),
                priceGroup("Price of the Auditor model", auditorPrices),
                state.auditor_model_locked ? h("p", { class: "muted", text: "The Auditor model is set in your shell environment (SASTRIKE_AUDITOR_MODEL). Change it there." }) : null,
              )
            : null,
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
