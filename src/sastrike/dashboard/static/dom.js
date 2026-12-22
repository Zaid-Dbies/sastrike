// Tiny DOM helpers. Everything the page shows is built with these, and text always goes in as text:
// finding titles, file names and snippets come from scanned code and from the model, so nothing here
// ever parses a string as markup.

export function h(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = String(value);
    else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2), value);
    else if (key === "value") node.value = value;
    else if (key === "checked" || key === "disabled" || key === "selected" || key === "required") node[key] = !!value;
    else node.setAttribute(key, String(value));
  }
  add(node, children);
  return node;
}

function add(node, children) {
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    if (Array.isArray(child)) add(node, child);
    else if (child instanceof Node) node.appendChild(child);
    else node.appendChild(document.createTextNode(String(child)));
  }
}

export function clear(node) {
  while (node.firstChild) node.removeChild(node.firstChild);
  return node;
}

export function replace(node, ...children) {
  clear(node);
  add(node, children);
  return node;
}

// An amount under one cent keeps the digits that say how much it is: a scan on a cheap model can
// cost a fraction of a cent, and "$0.00" would read as "free".
export function money(value, digits = 2) {
  const n = Number(value);
  if (!Number.isFinite(n)) return "$–";
  const size = Math.abs(n);
  if (digits === 2 && size > 0 && size < 0.00005) return "under $0.0001";
  if (digits === 2 && size > 0 && size < 0.01) return `$${n.toFixed(4)}`;
  return `$${n.toFixed(digits)}`;
}

export function when(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleString();
}

export function errorBox(message) {
  return h("div", { class: "alert", role: "alert", text: message });
}

// A message the user can act on, from whatever was thrown.
export function explain(err) {
  if (err && err.detail) return String(err.detail);
  if (err && err.message) return String(err.message);
  return "Something went wrong. Check that Sastrike is still running in the terminal.";
}
