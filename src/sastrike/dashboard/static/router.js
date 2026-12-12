// Entry point: decides which screen to show.

import * as account from "/static/account.js";
import * as api from "/static/api.js";
import { errorBox, explain, h, replace } from "/static/dom.js";
import * as estimate from "/static/estimate.js";
import * as home from "/static/home.js";
import * as live from "/static/live.js";
import * as newScan from "/static/new.js";
import * as results from "/static/results.js";
import * as review from "/static/review.js";
import * as setup from "/static/setup.js";

const app = document.getElementById("app");
let unmount = () => {};

function show(mountFn) {
  try {
    unmount();
  } catch (err) {
    /* a screen that fails to clean up must not block the next one */
  }
  unmount = mountFn() || (() => {});
}

function shell(active) {
  const page = h("main", { class: "page" });
  const link = (href, text, key) => h("a", { href, class: active === key ? "active" : "", text });
  const signOut = h("button", { class: "ghost", text: "Sign out" });
  signOut.addEventListener("click", async () => {
    try {
      await api.post("/api/account/logout");
    } finally {
      location.reload();
    }
  });
  const nav = api.isControl() ? [link("#/", "Scans", "home"), link("#/new", "New scan", "new"), link("#/setup", "Setup", "setup")] : [];
  replace(app, h("header", { class: "topbar" }, h("a", { class: "logo", href: "#/" }, h("img", { src: "/static/logo.svg", alt: "", width: "24", height: "24" }), "SASTRIKE"), h("nav", {}, nav), signedIn ? signOut : null), page);
  return page;
}

// Which screen a run needs, from its status and phase.
function screenFor(manifest) {
  const { status, phase } = manifest;
  if (status === "completed" || status === "failed") return "results";
  if (status === "paused" && phase === "approval") return "review";
  if (status === "created" || status === "estimating" || status === "awaiting_consent") return "estimate";
  if (status === "paused" && (phase === "estimate" || phase === "consent")) return "estimate";
  return "live";
}

// `force` skips the status check right after Start/Resume/the last decision, when the manifest on disk
// has not caught up with what was just asked for.
async function showRun(runId, force) {
  const page = shell("run");
  let data;
  try {
    data = await api.get(`/api/runs/${runId}`);
  } catch (err) {
    replace(page, errorBox(err.status === 404 ? "That scan does not exist." : explain(err)), h("a", { class: "btn", href: "#/", text: "Back to scans" }));
    return;
  }
  const screen = force || screenFor(data.manifest);
  const again = (toLive) => showRun(runId, toLive ? "live" : undefined);
  if (screen === "estimate" && api.isControl()) show(() => estimate.mount(page, { runId, data, onStarted: () => showRun(runId, "live") }));
  else if (screen === "review") show(() => review.mount(page, { runId, data, onMoved: again }));
  else if (screen === "results") show(() => results.mount(page, { runId, data }));
  else show(() => live.mount(page, { runId, data, onMoved: () => showRun(runId), onResumed: () => showRun(runId, "live") }));
}

async function route() {
  const hash = location.hash || "#/";
  if (!api.isControl()) {
    // Embedded in `sastrike scan`: one run, named in the address.
    const runId = new URLSearchParams(location.search).get("run") || (hash.startsWith("#/run/") ? hash.slice(6) : "");
    if (runId) return showRun(runId);
    const runs = await api.get("/api/runs");
    if (runs.length) return showRun(runs[0].run_id);
    replace(shell("home"), h("p", { class: "empty", text: "No scans yet." }));
    return undefined;
  }
  if (hash.startsWith("#/run/")) return showRun(hash.slice(6));
  if (hash === "#/setup") return show(() => setup.mount(shell("setup")));
  if (hash === "#/new") return show(() => newScan.mount(shell("new")));
  return show(() => home.mount(shell("home")));
}

let signedIn = false;

async function start() {
  try {
    await api.init();
    const who = await api.get("/api/account");
    signedIn = who.signed_in;
    const needsAccount = api.isControl() || who.exists;
    if (needsAccount && !who.signed_in) {
      const mode = who.exists ? "login" : "register";
      // Drop the one-time setup code from the address once it has been used.
      show(() => account.mount(app, { mode, onDone: () => location.replace(location.pathname) }));
      return;
    }
    // Only on first arrival (no address yet): a user who asks for the scan list gets the scan list.
    if (api.isControl() && location.hash === "") {
      const state = await api.get("/api/setup");
      if (!state.ready) location.hash = "#/setup";
    }
    window.addEventListener("hashchange", () => route().catch(fail));
    await route();
  } catch (err) {
    fail(err);
  }
}

function fail(err) {
  if (err && err.status === 401) {
    location.reload(); // the session ended (12 hours, or the server restarted): back to Sign in
    return;
  }
  replace(app, h("main", { class: "page" }, errorBox(explain(err))));
}

start();
