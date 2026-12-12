// Create account (first run) and Sign in. One account per machine; see dashboard/account.py.

import * as api from "/static/api.js";
import { explain, h, replace } from "/static/dom.js";

function passwordField(id, labelText, autocomplete) {
  const input = h("input", { id, type: "password", autocomplete, required: true, maxlength: 200 });
  const toggle = h("button", { type: "button", "aria-label": "Show password", text: "Show" });
  toggle.addEventListener("click", () => {
    const hidden = input.type === "password";
    input.type = hidden ? "text" : "password";
    toggle.textContent = hidden ? "Hide" : "Show";
    toggle.setAttribute("aria-label", hidden ? "Hide password" : "Show password");
  });
  return { input, node: h("div", { class: "field" }, h("label", { for: id, text: labelText }), h("div", { class: "pw" }, input, toggle)) };
}

// `mode` is "register" or "login". `onDone` runs after the server has set the session cookie.
export function mount(root, { mode, onDone }) {
  const registering = mode === "register";
  const username = h("input", { id: "username", type: "text", autocomplete: "username", required: true, maxlength: 32, spellcheck: "false", autocapitalize: "none" });
  const password = passwordField("password", "Password", registering ? "new-password" : "current-password");
  const repeat = registering ? passwordField("password2", "Repeat password", "new-password") : null;
  // Creating the account needs the one-time setup code from the terminal. The link `sastrike ui`
  // opens carries it; if the page was opened some other way, the user types it in.
  const codeFromLink = new URLSearchParams(location.search).get("setup") || "";
  const setupCode = registering && !codeFromLink
    ? h("input", { id: "setup-code", type: "text", autocomplete: "off", spellcheck: "false", required: true })
    : null;
  const error = h("div", { class: "alert hidden", role: "alert" });
  const submit = h("button", { type: "submit", class: "primary", text: registering ? "Create account →" : "Sign in to Sastrike →" });

  function showError(message) {
    error.textContent = message;
    error.classList.toggle("hidden", !message);
  }

  async function onSubmit(event) {
    event.preventDefault();
    showError("");
    if (registering && password.input.value !== repeat.input.value) {
      showError("The two passwords are not the same.");
      return;
    }
    submit.disabled = true;
    try {
      await api.post(registering ? "/api/account/register" : "/api/account/login", {
        username: username.value.trim(),
        password: password.input.value,
        setup_code: registering ? (setupCode ? setupCode.value.trim() : codeFromLink) : "",
      });
      password.input.value = "";
      if (repeat) repeat.input.value = "";
      onDone();
    } catch (err) {
      showError(explain(err));
      submit.disabled = false;
    }
  }

  const form = h(
    "form",
    { class: "auth-form", novalidate: "", onsubmit: onSubmit },
    h("h2", { text: registering ? "Create your account" : "Welcome back" }),
    h("p", {
      class: "sub",
      text: registering
        ? "First time here. Choose a username and a password for this computer."
        : "Sign in to continue.",
    }),
    h("div", { class: "field" }, h("label", { for: "username", text: "Username" }), username),
    password.node,
    repeat ? repeat.node : null,
    setupCode
      ? h("div", { class: "field" }, h("label", { for: "setup-code", text: "Setup code (printed in the terminal where you started Sastrike)" }), setupCode)
      : null,
    error,
    submit,
    registering
      ? h("p", { class: "auth-foot", text: "This protects the page on this computer. It does not encrypt your files." })
      : h("p", { class: "auth-foot", text: "Forgot the password? Run “sastrike ui reset-account” in the terminal." }),
    h("p", { class: "auth-lock", text: "Runs on this computer only" }),
  );

  const brand = document.getElementById("brand-panel").content.cloneNode(true);
  replace(root, h("main", { class: "auth" }, brand, h("section", { class: "auth-form-panel" }, form)));
  username.focus();
  return () => {};
}
