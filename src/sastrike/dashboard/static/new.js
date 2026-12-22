// New scan: give Sastrike the code (a zip, or a folder on this computer) and choose a spending limit.
// This step is free: no code is sent and nothing is charged.

import * as api from "/static/api.js";
import { errorBox, explain, h, replace } from "/static/dom.js";

const PRESETS = [2, 5, 10, 25];

function size(bytes) {
  const n = Number(bytes) || 0;
  if (n >= 1024 ** 3) return `${(n / 1024 ** 3).toFixed(1)} GB`;
  if (n >= 1024 ** 2) return `${(n / 1024 ** 2).toFixed(1)} MB`;
  return `${Math.max(1, Math.round(n / 1024))} KB`;
}

export function mount(root) {
  let source = "zip"; // "zip" or "folder"
  let uploaded = null; // {target_path, name, files, bytes} once a zip has been unpacked
  let budget = null; // null = the configured default
  let mode = "auto";

  const message = h("div", {});
  const fileInput = h("input", { type: "file", accept: ".zip,application/zip", class: "hidden", "aria-label": "Zip file" });
  const dropTitle = h("strong", { text: "Drop a .zip here" });
  const dropHint = h("span", { class: "muted", text: "or click to choose one · up to 1 GB" });
  const drop = h("div", { class: "drop big", tabindex: "0", role: "button" }, h("div", { class: "drop-icon", "aria-hidden": "true", text: "↑" }), dropTitle, dropHint, fileInput);
  const folder = h("input", { type: "text", placeholder: "/Users/you/code/my-app", spellcheck: "false", "aria-label": "Folder path" });
  // The folder option is built once. What it says depends on where Sastrike runs: on this computer
  // it reads any folder in the home folder; in Docker it reads only the one folder shared with it.
  const folderLabel = h("label", { text: "Folder path (inside your home folder)" });
  const folderHint = h("p", { class: "muted", text: "The folder is read where it is. Nothing is copied or changed." });
  const projectRow = h("div", { class: "segmented project-list hidden" });
  const folderPanel = h("div", { class: "field" }, folderLabel, projectRow, folder, folderHint);
  let projects = []; // [path, button] for each folder found in the shared folder
  const custom = h("input", { type: "number", min: "0.5", max: "1000", step: "0.5", placeholder: "Other", "aria-label": "Other spending limit in USD", class: "preset-input" });
  const noAudit = h("input", { type: "checkbox", id: "no-audit" });
  const go = h("button", { class: "primary big", text: "Estimate cost — free" });
  const readiness = h("div", { class: "readiness" });
  const sourceBody = h("div", {});
  const presetRow = h("div", { class: "segmented" });
  const modeRow = h("div", { class: "segmented" });
  const modeHelp = h("p", { class: "muted" });
  const sourceTabs = h("div", { class: "segmented wide" });

  async function sendFile(file) {
    if (!file) return;
    uploaded = null;
    replace(message);
    drop.classList.add("busy");
    dropTitle.textContent = `Uploading ${file.name}…`;
    dropHint.textContent = `${size(file.size)} · unpacking on this computer`;
    try {
      uploaded = await api.upload("/api/uploads", file);
      drop.classList.remove("busy");
      drop.classList.add("done");
      dropTitle.textContent = file.name;
      dropHint.textContent = `${uploaded.files} files · ${size(uploaded.bytes)} unpacked · click to choose a different zip`;
    } catch (err) {
      drop.classList.remove("busy", "done");
      dropTitle.textContent = "Drop a .zip here";
      dropHint.textContent = "or click to choose one · up to 1 GB";
      replace(message, errorBox(explain(err)));
    }
    refresh();
  }

  drop.addEventListener("click", () => fileInput.click());
  drop.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") fileInput.click();
  });
  fileInput.addEventListener("change", () => sendFile(fileInput.files[0]));
  drop.addEventListener("dragover", (e) => {
    e.preventDefault();
    drop.classList.add("over");
  });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (e) => {
    e.preventDefault();
    drop.classList.remove("over");
    sendFile(e.dataTransfer.files[0]);
  });
  // Typing must never rebuild the page: a field that is taken out of the page and put back loses the
  // cursor, and every letter then needs another click. Typing only updates what depends on the text.
  folder.addEventListener("input", () => {
    markProjects();
    updateStart();
  });
  custom.addEventListener("input", () => {
    budget = custom.value.trim() === "" ? null : Number(custom.value);
    markPresets();
    updateStart();
  });

  function option(row, label, active, onPick) {
    const button = h("button", { type: "button", class: active ? "active" : "", text: label });
    button.addEventListener("click", onPick);
    row.appendChild(button);
    return button;
  }

  // The spending-limit buttons are built once and only re-marked afterwards, so the "Other" box next
  // to them stays where it is while it is typed in.
  const presets = [null, ...PRESETS].map((amount) => [
    amount,
    option(presetRow, amount === null ? "Default" : `$${amount}`, false, () => {
      budget = amount;
      custom.value = "";
      markPresets();
      updateStart();
    }),
  ]);
  presetRow.appendChild(custom);

  function markPresets() {
    for (const [amount, button] of presets) button.classList.toggle("active", budget === amount);
  }

  function markProjects() {
    for (const [path, button] of projects) button.classList.toggle("active", folder.value.trim() === path);
  }

  // In Docker: say which folder is shared and offer what is in it, so nothing has to be typed.
  function showShared(shared) {
    if (!shared || !shared.shared) return;
    const where = shared.host_known ? shared.host : "the projects folder next to docker-compose.yml";
    folderLabel.textContent = "Folder to scan";
    folder.placeholder = `${shared.host_known ? shared.host : shared.inside}/my-app`;
    folderHint.textContent = `Sastrike runs in Docker, so it can read only the folders inside ${where} on your computer. Put the project there, or set SASTRIKE_PROJECTS to the folder that holds your projects and start Sastrike again. The folder is read where it is. Nothing is copied or changed.`;
    replace(projectRow);
    projects = (shared.projects || []).map((p) => [
      p.path,
      option(projectRow, p.name, false, () => {
        folder.value = p.path;
        markProjects();
        updateStart();
      }),
    ]);
    if (!projects.length) projectRow.appendChild(h("span", { class: "muted", text: `No folders in ${where} yet.` }));
    projectRow.classList.remove("hidden");
    markProjects();
  }

  function updateStart() {
    const ready = source === "zip" ? !!uploaded : folder.value.trim() !== "";
    go.disabled = !ready || (budget !== null && !(budget > 0));
  }

  function refresh() {
    replace(sourceTabs);
    option(sourceTabs, "Upload a zip", source === "zip", () => {
      source = "zip";
      refresh();
    });
    option(sourceTabs, "Use a folder on this computer", source === "folder", () => {
      source = "folder";
      refresh();
    });
    replace(sourceBody, source === "zip" ? drop : folderPanel);
    markPresets();
    replace(modeRow);
    option(modeRow, "Automatic", mode === "auto", () => {
      mode = "auto";
      refresh();
    });
    option(modeRow, "Full", mode === "full", () => {
      mode = "full";
      refresh();
    });
    modeHelp.textContent =
      mode === "auto"
        ? "The first scan of a project reads everything. Later scans read only the files that changed, which costs less."
        : "Reads every file again, even ones that have not changed since the last scan.";
    updateStart();
  }

  go.addEventListener("click", async () => {
    replace(message);
    const target = source === "zip" ? uploaded && uploaded.target_path : folder.value.trim();
    if (!target) return;
    go.disabled = true;
    go.textContent = "Reading the code…";
    try {
      const created = await api.post("/api/scans", { target_path: target, mode, no_audit: noAudit.checked, budget_usd: budget });
      location.hash = `#/run/${created.run_id}`;
    } catch (err) {
      replace(message, errorBox(explain(err)));
      go.textContent = "Estimate cost — free";
      refresh();
    }
  });

  // What is ready on this machine, so a missing key or a stopped Docker is seen before the upload.
  api
    .get("/api/setup")
    .then((state) => {
      const engines = state.engines || [];
      const ok = engines.filter((e) => e.ok).length;
      const item = (good, text) => h("span", { class: `ready-item ${good ? "good" : "warn"}` }, h("span", { class: "mark", text: good ? "✓" : "!" }), text);
      replace(
        readiness,
        item(state.key !== "missing", state.key !== "missing" ? "API key saved" : "No API key yet"),
        state.price_problem ? item(false, "A model has no price yet") : null,
        item(ok === engines.length, `${ok} of ${engines.length} engines ready`),
        item(state.docker.ok, state.docker.ok ? "Docker running" : "Docker off (needed for PHP)"),
        state.php && !state.php.ok && state.docker.ok ? item(false, "PHP tools not installed") : null,
        h("a", { href: "#/setup", text: "Open Setup" }),
      );
    })
    .catch(() => {});

  api
    .get("/api/folders")
    .then(showShared)
    .catch(() => {});

  replace(
    root,
    h("p", { class: "eyebrow", text: "Step 1 of 3 · free" }),
    h("h2", { text: "New scan" }),
    h("p", { class: "sub", text: "Choose the code and a spending limit. Your code is not sent anywhere and nothing is charged at this step." }),
    readiness,
    h(
      "div",
      { class: "estimate-layout" },
      h(
        "div",
        { class: "estimate-main" },
        h("section", { class: "card" }, h("h3", { text: "1 · The code" }), sourceTabs, sourceBody),
        h(
          "section",
          { class: "card" },
          h("h3", { text: "2 · Spending limit" }),
          presetRow,
          h("p", { class: "muted", text: "The scan pauses when it reaches this amount. You see the estimated cost on the next screen before anything is charged." }),
        ),
        h(
          "section",
          { class: "card" },
          h("h3", { text: "3 · Options" }),
          h("label", { class: "field-label", text: "Scan mode" }),
          modeRow,
          modeHelp,
          h(
            "label",
            { class: "check option", for: "no-audit" },
            noAudit,
            h("span", {}, h("strong", { text: "Skip the audit pass" }), h("span", { class: "muted", text: " Cheaper and faster, but more false positives reach your review." })),
          ),
        ),
      ),
      h(
        "aside",
        { class: "estimate-side" },
        h(
          "div",
          { class: "card start-card" },
          h("h3", { text: "What happens next" }),
          h("ol", { class: "next-steps" }, h("li", { text: "Sastrike reads the project and works out the cost. Free." }), h("li", { text: "You see the estimate and what would be sent, and decide." }), h("li", { text: "The scan runs. You review the findings." })),
          message,
          go,
        ),
      ),
    ),
  );
  refresh();
  return () => {};
}
