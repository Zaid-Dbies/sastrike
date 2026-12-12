// The only place the page talks to the server. Every call carries the session token the server gives
// our own page (see /api/session in server.py); the sign-in cookie rides along by itself.

let token = "";
let control = false;

export class ApiError extends Error {
  constructor(status, detail, body) {
    super(detail || `Request failed (${status})`);
    this.status = status;
    this.detail = detail || `Request failed (${status})`;
    this.body = body || {};
  }
}

export async function init() {
  const res = await fetch("/api/session", { credentials: "same-origin" });
  if (!res.ok) throw new ApiError(res.status, "Could not start a session with the server.");
  const body = await res.json();
  token = body.token;
  control = !!body.control;
  return { control };
}

export function isControl() {
  return control;
}

async function call(method, path, options = {}) {
  const headers = { "X-Sastrike-Token": token, ...(options.headers || {}) };
  let res;
  try {
    res = await fetch(path, { method, headers, body: options.body, credentials: "same-origin" });
  } catch (err) {
    throw new ApiError(0, "The server did not answer. Is Sastrike still running in the terminal?");
  }
  if (!res.ok) {
    let body = {};
    try {
      body = await res.json();
    } catch (err) {
      body = {};
    }
    const detail = typeof body.detail === "string" ? body.detail : "";
    throw new ApiError(res.status, detail || `Request failed (${res.status})`, body);
  }
  return res;
}

export async function get(path) {
  return (await call("GET", path)).json();
}

export async function post(path, body) {
  const res = await call("POST", path, {
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body === undefined ? {} : body),
  });
  return res.json();
}

// The file is sent as the raw request body, so the server can stream it to disk and stop at its limit.
export async function upload(path, file) {
  const url = `${path}?name=${encodeURIComponent(file.name)}`;
  return (await call("POST", url, { headers: { "Content-Type": "application/zip" }, body: file })).json();
}

// Report files need the token too, so a plain link would be refused: fetch it, then hand it to the browser.
export async function download(path, filename) {
  const blob = await (await call("GET", path)).blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function wsUrl(runId) {
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${location.host}/ws/${encodeURIComponent(runId)}?token=${encodeURIComponent(token)}`;
}
