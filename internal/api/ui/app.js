"use strict";
const $ = id => document.getElementById(id);
let planned = null;   // {hash, document} the Apply button may use
const tokKey = "dmzd.token";
let csrf = "";        // R-SEC-51: the session's CSRF token, sent on every request that changes something
$("tok").value = sessionStorage.getItem(tokKey) || "";
$("save").onclick = () => { sessionStorage.setItem(tokKey, $("tok").value.trim()); start(); };

async function api(method, path, body, raw) {
  const h = {};
  const t = sessionStorage.getItem(tokKey);
  if (t) h.Authorization = "Bearer " + t;
  else if (csrf && method !== "GET") h["X-Dmz-CSRF"] = csrf;
  let data = body;
  if (body !== undefined && typeof body !== "string") { data = JSON.stringify(body); h["Content-Type"] = "application/json"; }
  const r = await fetch(path, { method, headers: h, body: data, credentials: "same-origin" });
  const text = await r.text();
  let j = null; try { j = JSON.parse(text); } catch (e) {}
  if (r.status === 401 && !t && path !== "/v1/session") showLogin("Your session has ended: log in again.");
  if (!r.ok) { const err = new Error((j && j.error) || text || r.status); err.status = r.status; err.body = j; throw err; }
  return raw ? text : j;
}

// R-API-25: the login. Without a session (and without a token) only the login form is shown.
function showLogin(msg) {
  csrf = "";
  $("app").hidden = true; $("logout").hidden = true; $("who").textContent = "";
  $("login").hidden = false;
  $("loginmsg").className = "tight " + (msg ? "bad" : "");
  $("loginmsg").textContent = msg || "";
  $("user").focus();
}
function showApp(s) {
  $("login").hidden = true; $("app").hidden = false;
  if (s) { csrf = s.csrf; $("who").textContent = s.user + " (" + s.role + ")"; $("logout").hidden = false; $("tokbox").hidden = true; }
  else { $("who").textContent = "API token"; $("logout").hidden = true; $("tokbox").hidden = false; }
  refresh(); loadAlerts();
}
$("loginform").onsubmit = async ev => {
  ev.preventDefault();
  $("dologin").disabled = true;
  try {
    const s = await api("POST", "/v1/session", { user: $("user").value.trim(), password: $("pass").value });
    $("pass").value = "";
    showApp(s);
  } catch (e) {
    $("pass").value = "";
    showLogin(e.status === 429 ? "Too many failed logins: wait a few minutes and try again." : e.message);
  } finally { $("dologin").disabled = false; }
};
$("logout").onclick = async () => { try { await api("DELETE", "/v1/session"); } catch (e) {} showLogin("Logged out."); $("loginmsg").className = "tight mut"; };
async function start() {
  if (sessionStorage.getItem(tokKey)) { showApp(null); return; }
  try { showApp(await api("GET", "/v1/session")); }
  catch (e) {
    if (e.status === 404) showApp(null); // a listener without web users (the unix socket): the token or nothing
    else showLogin("");
  }
}
const say = (t, cls) => { const m = $("msg"); m.className = "row " + (cls || ""); m.textContent = t; };

// R-API-7: the page is built with DOM calls and textContent, never by parsing markup, so a value from the box cannot become markup.
function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const k of Object.keys(attrs || {})) {
    if (k === "class") e.className = attrs[k]; else e.setAttribute(k, attrs[k]);
  }
  for (const c of kids.flat()) if (c !== null && c !== undefined && c !== false) e.append(c instanceof Node ? c : String(c));
  return e;
}
const show = (id, ...kids) => $(id).replaceChildren(...kids.flat().filter(k => k !== null && k !== undefined && k !== false));
const errBox = (cls, title, lines) => [h("span", { class: cls }, title), lines ? h("pre", {}, lines.join("\n")) : null];

async function refresh() {
  try {
    const v = await api("GET", "/v1/status");
    $("ver").textContent = "v" + v.version;
    const p = v.pending;
    show("pending", p ? [h("b", { class: "warn" }, "An apply waits for its confirm"), ` (id ${p.id}). It rolls back at `, h("b", {}, new Date(p.deadline).toLocaleTimeString()), " unless you confirm."] : "None.");
    $("confirm").disabled = $("rollback").disabled = !p;
    $("confirm").dataset.id = p ? p.id : "";
  } catch (e) { show("pending", h("span", { class: "bad" }, e.message)); }
}

$("load").onclick = async () => { try { $("doc").value = await api("GET", "/v1/config", undefined, true); say("Loaded.", "ok"); } catch (e) { say(e.message, "bad"); } };

$("validate").onclick = async () => {
  try {
    const r = await api("POST", "/v1/validate", $("doc").value);
    if (r.valid) say("The document is valid.", "ok");
    else { say("", "bad"); show("msg", errBox("bad", `${r.errors.length} error(s):`, r.errors)); }
  } catch (e) { say(e.message, "bad"); }
};

function diffNodes(d) {
  const out = [];
  d.split("\n").forEach((l, i) => {
    if (i) out.push("\n");
    out.push(l[0] === "+" ? h("span", { class: "add" }, l) : l[0] === "-" ? h("span", { class: "del" }, l) : l);
  });
  return out;
}

$("plan").onclick = async () => {
  planned = null; $("apply").disabled = true;
  try {
    const cp = await api("POST", "/v1/plan", $("doc").value);
    $("planbox").hidden = false;
    $("hash").textContent = cp.hash.slice(0, 12);
    const eff = cp.effects || [];
    show("effects", cp.error ? h("p", { class: "bad" }, "The apply would fail: " + cp.error) : null,
      eff.length ? h("ul", {}, eff.map(e => h("li", {}, e))) : (cp.error ? null : h("p", { class: "ok" }, "Nothing to change.")));
    const files = cp.files || [];
    show("files", files.length ? [h("h3", {}, "Files"), files.map(f =>
      h("details", {}, h("summary", {}, h("span", { class: "tag" }, f.action), " " + f.path + (f.secret ? " (secret)" : "")),
        h("pre", {}, f.diff ? diffNodes(f.diff) : "no diff shown")))] : null);
    const rows = [];
    const row = (a, b) => rows.push(h("tr", {}, h("td", {}, a), h("td", {}, b)));
    for (const s of cp.services || []) row(s.name, s.action);
    for (const d of cp.drops || []) row(d.name, "delete link: " + d.why);
    for (const p of cp.packages || []) row(p, "install");
    for (const r of cp.removed || []) row(r, "remove stale file");
    show("svcs", rows.length ? [h("h3", {}, "Services and others"), h("table", {}, rows)] : null);
    if (!cp.error) { planned = { hash: cp.hash, document: $("doc").value }; $("apply").disabled = false; }
    say("Planned. Nothing has changed on the box.", "mut");
  } catch (e) {
    $("planbox").hidden = true;
    if (e.body && e.body.errors) { say("", "bad"); show("msg", errBox("bad", "The document is invalid:", e.body.errors)); } else say(e.message, "bad");
  }
};

$("apply").onclick = async () => {
  if (!planned) return;
  if (!confirm("Apply this plan? The box rolls back by itself unless you confirm within the window.")) return;
  try {
    const r = await api("POST", "/v1/apply", { document: planned.document, hash: planned.hash, window_minutes: +$("win").value, save: $("save2").checked });
    say("Applied. Confirm before " + new Date(r.pending.deadline).toLocaleTimeString() + " or it rolls back.", "warn");
    planned = null; $("apply").disabled = true; refresh();
  } catch (e) { say(e.status === 409 ? "The box changed since the plan, or another apply waits: " + e.message + " (plan again)" : e.message, "bad"); }
};

$("confirm").onclick = async () => { try { await api("POST", "/v1/confirm", { id: $("confirm").dataset.id }); say("Confirmed.", "ok"); refresh(); } catch (e) { say(e.message, "bad"); } };
$("rollback").onclick = async () => { if (!confirm("Roll back to the state before the apply?")) return; try { await api("POST", "/v1/rollback"); say("Rolled back.", "ok"); refresh(); } catch (e) { say(e.message, "bad"); } };
$("refresh").onclick = refresh;

const sync = t => { $("sync").hidden = false; $("sync").textContent = t; };
$("syncst").onclick = async () => { try { const s = await api("GET", "/v1/sync/status"); sync(`this node  ${s.local}\npeer       ${s.peer}\n${s.in_sync ? "in sync" : "DIFFERENT: push the shared sections to bring the peer up to date"}`); } catch (e) { sync(e.message); } };
$("push").onclick = async () => { if (!confirm("Push this node's shared sections (firewall, vpn, dns, monitor, performance) to the peer?")) return; try { const r = await api("POST", "/v1/sync/push", { window_minutes: +$("win").value }); sync(r.changed ? "The peer applied and confirmed the new sections." : "The peer already has them."); } catch (e) { sync(e.message); } };

const sevCls = { critical: "bad", warning: "warn", info: "mut" };
async function loadAlerts() {
  try {
    const r = await api("GET", "/v1/alerts" + ($("alerts-all").checked ? "?all=1" : ""));
    const a = r.alerts || [];
    if (!a.length) { show("alerts", h("span", { class: "ok" }, "No alerts.")); return; }
    show("alerts", h("table", {}, h("tr", {}, ["id", "subject", "severity", "state", "reason", ""].map(t => h("th", {}, t))),
      a.map(x => {
        const ack = x.class === "defect" && x.state === "firing" && !x.acked
          ? h("button", { class: "ack", "data-id": x.id, "data-subject": x.subject }, "Acknowledge") : null;
        return h("tr", {}, h("td", {}, h("span", { class: "tag" }, x.id)), h("td", {}, x.subject), h("td", { class: sevCls[x.severity] || "" }, x.severity),
          h("td", {}, x.state + (x.acked ? " (acked)" : "")), h("td", {}, x.reason), h("td", {}, ack));
      })));
  } catch (e) { show("alerts", h("span", { class: "bad" }, e.message)); }
}
$("alerts-refresh").onclick = loadAlerts;
$("alerts-all").onchange = loadAlerts;
$("alerts").onclick = async e => {
  const b = e.target.closest("button.ack");
  if (!b) return;
  try { await api("POST", "/v1/alerts/ack", { ID: b.dataset.id, Subject: b.dataset.subject }); say("Acknowledged " + b.dataset.id + ".", "ok"); loadAlerts(); }
  catch (err) { say(err.message, "bad"); }
};

const levelCls = { ok: "ok", warn: "warn", defect: "bad" };
const levelTag = { ok: "ok     ", warn: "warn   ", defect: "DEFECT " };
$("doctor-run").onclick = async () => {
  try {
    const r = await api("GET", "/v1/doctor");
    const f = r.findings || [];
    const n = { ok: 0, warn: 0, defect: 0 };
    f.forEach(x => n[x.level]++);
    $("doctor-sum").textContent = `${n.ok} ok, ${n.warn} warning(s), ${n.defect} defect(s): exit ${r.exit}`;
    show("doctor", h("table", {}, f.map(x =>
      h("tr", {}, h("td", { class: levelCls[x.level] || "" }, h("span", { class: "tag" }, levelTag[x.level] || x.level)),
        h("td", {}, x.check), h("td", {}, x.alert ? h("span", { class: "tag" }, x.alert) : null), h("td", {}, x.text)))));
  } catch (e) { show("doctor", h("span", { class: "bad" }, e.message)); }
};

start();
setInterval(() => { if (!$("app").hidden) loadAlerts(); }, 15000);
