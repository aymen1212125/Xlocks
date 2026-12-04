"use strict";
const $ = (id) => document.getElementById(id);
const fragment = new URLSearchParams(location.hash.slice(1)).get("token");
let token = fragment || "";
try {
  if (fragment) sessionStorage.setItem("xlocksToken", fragment);
  else token = sessionStorage.getItem("xlocksToken") || "";
} catch (_) { /* storage unavailable: token lives in memory only */ }
if (fragment) history.replaceState(null, "", location.pathname);
let current = null;

async function api(path, method = "GET", payload) {
  const response = await fetch("/api/" + path, {
    method,
    headers: { Authorization: "Bearer " + token, "Content-Type": "application/json" },
    body: payload ? JSON.stringify(payload) : undefined,
  });
  const data = await response.json();
  if (response.status === 401) $("login").hidden = false;
  if (!response.ok) throw new Error(data.error || response.statusText);
  $("login").hidden = true;
  return data;
}

// Domains come from network traffic, so only textContent is used (never innerHTML).
function row(values, actions) {
  const tr = document.createElement("tr");
  for (const [text, cls] of values) {
    const td = document.createElement("td");
    td.textContent = text;
    if (cls) td.className = cls;
    tr.append(td);
  }
  const td = document.createElement("td");
  for (const [label, handler] of actions) {
    const button = document.createElement("button");
    button.textContent = label;
    button.addEventListener("click", () => run(handler));
    td.append(button);
  }
  tr.append(td);
  return tr;
}

function showStatus(s) {
  current = s;
  const on = s.mode === "ON";
  $("toggle").setAttribute("aria-checked", String(on));
  $("state").textContent = s.mode === "PAUSED" && s.paused_until
    ? "PAUSED until " + new Date(s.paused_until * 1000).toLocaleTimeString() : s.mode;
  const total = Object.values(s.blocklists).reduce((a, b) => a + b, 0);
  $("summary").textContent = total.toLocaleString() + " domains in imported blocklists";
  if (document.activeElement !== $("threshold")) {
    $("threshold").value = s.threshold;
    $("thresholdValue").textContent = Number(s.threshold).toFixed(2);
  }
  if (document.activeElement !== $("backend")) {
    $("backend").replaceChildren(...s.backends.map((name) =>
      new Option(name === "heuristic" ? "Heuristic (built in)" : name + " (local LLM)", name)));
    $("backend").value = s.backend;
  }
}

const override = (domain, action) => () => api("rules", "POST", { domain, action });

async function refresh() {
  showStatus(await api("status"));
  const [events, rules] = await Promise.all([api("events?limit=100" + ($("pending").checked ? "" : "&exclude=PENDING")), api("rules")]);
  $("events").replaceChildren(...events.map((e) => {
    const tr = row([
      [new Date(e.timestamp * 1000).toLocaleTimeString()], [e.domain], [e.verdict, e.verdict],
      [e.confidence === null ? "–" : Math.round(e.confidence * 100) + "%"],
      [e.latency_ms === null ? "–" : e.latency_ms.toFixed(1) + " ms"], [e.kind],
    ], [e.verdict === "BLOCK" ? ["Allow", override(e.domain, "ALLOW")]
                              : ["Block", override(e.domain, "BLOCK")]]);
    tr.title = e.reason;
    return tr;
  }));
  const manual = rules.manual.map((r) => row(
    [[r.domain], [r.action, r.action], ["manual"]],
    [["Remove", () => api("rules/" + encodeURIComponent(r.domain), "DELETE")]]));
  const learned = rules.learned.map((r) => {
    const tr = row([[r.domain], [r.status, r.status], ["learned by AI"]], [
      ["Allow", override(r.domain, "ALLOW")],
      ["Forget", () => api("learned/" + encodeURIComponent(r.domain), "DELETE")],
    ]);
    tr.title = r.reason;
    return tr;
  });
  $("rules").replaceChildren(...manual, ...learned);
}

async function run(action) {
  try {
    if (action) await action();
    await refresh();
    $("error").hidden = true;
  } catch (error) {
    $("error").textContent = error.message;
    $("error").hidden = false;
  }
}

$("toggle").addEventListener("click", () =>
  run(() => api("mode", "POST", { mode: current && current.mode === "ON" ? "OFF" : "ON" })));
$("pause").addEventListener("click", () =>
  run(() => api("mode", "POST", { mode: "PAUSED", minutes: 15 })));
$("threshold").addEventListener("input", (e) => {
  $("thresholdValue").textContent = Number(e.target.value).toFixed(2);
});
$("threshold").addEventListener("change", (e) =>
  run(() => api("settings", "POST", { threshold: Number(e.target.value) })));
$("backend").addEventListener("change", (e) =>
  run(() => api("settings", "POST", { backend: e.target.value })));
$("ruleForm").addEventListener("submit", (e) => {
  e.preventDefault();
  run(async () => {
    await override($("ruleDomain").value, $("ruleAction").value)();
    $("ruleDomain").value = "";
  });
});
$("login").addEventListener("submit", (e) => {
  e.preventDefault();
  token = $("token").value.trim();
  try { sessionStorage.setItem("xlocksToken", token); } catch (_) { /* memory only */ }
  run();
});

run();
setInterval(() => { if (!document.hidden && $("login").hidden) run(); }, 2000);
