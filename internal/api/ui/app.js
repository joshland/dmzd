"use strict";
const $ = id => document.getElementById(id);
let planned = null;   // {hash, document} the Apply button may use
const tokKey = "dmzd.token";
let csrf = "";        // R-SEC-53: the session's CSRF token, sent on every request that changes something
let role = "";        // the session's role (apply or read); "" with an API token
let pendingNow = false;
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
  $("app").hidden = true; $("tabs").hidden = true; $("logout").hidden = true; $("who").textContent = ""; $("host").textContent = "";
  $("login").hidden = false;
  $("loginmsg").className = "tight " + (msg ? "bad" : "");
  $("loginmsg").textContent = msg || "";
  $("user").focus();
}
function showApp(s) {
  $("login").hidden = true; $("app").hidden = false; $("tabs").hidden = false;
  if (s) { csrf = s.csrf; role = s.role; $("who").textContent = s.user + " (" + s.role + ")"; $("logout").hidden = false; $("tokbox").hidden = true; }
  else { role = ""; $("who").textContent = "API token"; $("logout").hidden = true; $("tokbox").hidden = false; }
  showTab(tabOfHash(location.hash.slice(1)));
  refresh(); loadAlerts(); loadHome(); loadOverview();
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

// R-API-37: four looks over the one page, one set of stylesheets on at a time, the choice kept in the browser. Bento (the default): the top rail, the
// design system and the swirl (R-API-36). dmzd: the design system with the side navigation (Q-WEB-19). Classic: its own sheet, the side navigation.
// A look changes classes, which navigation is shown and where the account controls sit; the panels, their ids and the script are the same in all four.
// Bento lite (owner, 2026-12-21): Bento's sheets and layout without the swirl or any other motion (dz-still).
const LOOKS = ["bento", "bento-lite", "dmzd", "classic"];
let look = "bento";
function setLook(l) {
  if (!LOOKS.includes(l)) l = "bento";
  look = l;
  document.querySelectorAll("link[data-look]").forEach(k => { k.disabled = !k.dataset.look.split(" ").includes(l); });
  const bento = l === "bento" || l === "bento-lite";
  document.documentElement.classList.toggle("dz-still", l === "bento-lite");
  $("frame").classList.toggle("dz-app", bento);
  $("app").className = bento ? "dz-sheet" : l === "dmzd" ? "dz-shell dz-shell--band" : "";
  $("rail").hidden = !bento; $("top").hidden = bento; $("tabs-side").hidden = bento;
  (bento ? $("railend") : $("top")).append($("account"));
  $("look").value = l;
  try { localStorage.setItem("dmzd.look", l); } catch (e) {}
  showTab(curTab);
}
$("look").onchange = () => setLook($("look").value);

// R-API-7: the page is built with DOM calls and textContent, never by parsing markup, so a value from the box cannot become markup.
function h(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const k of Object.keys(attrs || {})) {
    if (k === "class") e.className = attrs[k]; else e.setAttribute(k, attrs[k]);
  }
  for (const c of kids.flat(Infinity)) if (c !== null && c !== undefined && c !== false) e.append(c instanceof Node ? c : String(c));
  return e;
}
// show flattens every level: showPlan passes [heading, [details...]], which one level would turn into "[object HTMLDetailsElement]".
const show = (id, ...kids) => $(id).replaceChildren(...kids.flat(Infinity).filter(k => k !== null && k !== undefined && k !== false));
const errBox = (cls, title, lines) => [h("span", { class: cls }, title), lines ? h("pre", {}, lines.join("\n")) : null];

async function refresh() {
  try {
    const v = await api("GET", "/v1/status");
    $("tkver").textContent = v.version; $("ver").textContent = "v" + v.version;
    const p = v.pending;
    statusNow = { pending: p || null, ha: v.ha || null, version: v.version };
    renderNode();
    $("frame").classList.toggle("dz-app--band", !!p); // R-API-35: the signal band while a change waits to be kept
    pendingBar();
    show("pending", p ? [h("b", {}, "A change is running on trial."), " Check that everything still works, then keep it. Without that it is undone by itself at ",
      h("b", {}, new Date(p.deadline).toLocaleTimeString()), "."] : null);
    $("confirm").disabled = $("rollback").disabled = !p;
    $("confirm").dataset.id = p ? p.id : "";
    if (!!p !== pendingNow) { pendingNow = !!p; if (!p) loadHome(); else renderHome(); }
    renderStatus();
  } catch (e) { statusNow = { error: e.message }; pendingBar(); show("pending", h("b", {}, e.message)); renderStatus(); }
}

// Q-WEB-18, R-API-34: the Advanced tab edits dmzd.yml as the file is (on a box with one file, that file), with this node's node.yml beside it, read only.
// The box joins the text with node.yml for validate, plan and apply. The text fills itself when the page loads and after a change is kept or undone,
// unless it was edited here; Load from the box always replaces it.
let docEdited = false, docSplit = false;
$("doc").addEventListener("input", () => { docEdited = true; });
async function loadFiles(force) {
  if (docEdited && !force) return;
  let f;
  try { f = await api("GET", "/v1/config/files"); } catch (e) { say(e.message, "bad"); return; }
  docSplit = !!f.split;
  $("docname").textContent = f.shared_path || "";
  if ($("doc").value !== f.shared) $("doc").value = f.shared;
  docEdited = false;
  $("nodebox").hidden = !f.split;
  $("nodename").textContent = f.node_path || "";
  $("nodedoc").textContent = f.node || "";
}
// fullDoc is the document the text stands for: joined with node.yml on the box, or the text itself on a box with one file.
async function fullDoc() {
  const t = $("doc").value;
  return docSplit ? (await api("POST", "/v1/config/join", t)).document : t;
}
const docErr = (e, what) => { if (e.body && e.body.errors) { say("", "bad"); show("msg", errBox("bad", what, e.body.errors)); } else say(e.message, "bad"); };

$("load").onclick = async () => { await loadFiles(true); say("Loaded.", "ok"); };

$("validate").onclick = async () => {
  try {
    const r = await api("POST", "/v1/validate", await fullDoc());
    if (r.valid) say("The document is valid.", "ok");
    else { say("", "bad"); show("msg", errBox("bad", `${r.errors.length} error(s):`, r.errors)); }
  } catch (e) { docErr(e, "The document is invalid:"); }
};

function diffNodes(d) {
  const out = [];
  d.split("\n").forEach((l, i) => {
    if (i) out.push("\n");
    out.push(l[0] === "+" ? h("span", { class: "add" }, l) : l[0] === "-" ? h("span", { class: "del" }, l) : l);
  });
  return out;
}

function showPlan(cp, effId, filesId) {
  const eff = cp.effects || [];
  show(effId, cp.error ? h("p", { class: "bad" }, "The apply would fail: " + cp.error) : null,
    eff.length ? h("ul", {}, eff.map(e => h("li", {}, e))) : (cp.error ? null : h("p", { class: "ok" }, "Nothing to change.")));
  const files = cp.files || [];
  show(filesId, files.length ? [h("h3", {}, "Files"), files.map(f =>
    h("details", {}, h("summary", {}, h("span", { class: "tag" }, f.action), " " + f.path + (f.secret ? " (secret)" : "")),
      h("pre", {}, f.diff ? diffNodes(f.diff) : "no diff shown")))] : null);
}

$("plan").onclick = async () => {
  planned = null; $("apply").disabled = true;
  try {
    const doc = await fullDoc();
    const cp = await api("POST", "/v1/plan", doc);
    $("planbox").hidden = false;
    $("hash").textContent = cp.hash.slice(0, 12);
    showPlan(cp, "effects", "files");
    const rows = [];
    const row = (a, b) => rows.push(h("tr", {}, h("td", {}, a), h("td", {}, b)));
    for (const s of cp.services || []) row(s.name, s.action);
    for (const d of cp.drops || []) row(d.name, "delete link: " + d.why);
    for (const p of cp.packages || []) row(p, "install");
    for (const r of cp.removed || []) row(r, "remove stale file");
    show("svcs", rows.length ? [h("h3", {}, "Services and others"), h("table", {}, rows)] : null);
    if (!cp.error) { planned = { hash: cp.hash, document: doc }; $("apply").disabled = false; }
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
    planned = null; $("apply").disabled = true; docEdited = false; refresh();
  } catch (e) { say(e.status === 409 ? "The box changed since the plan, or another apply waits: " + e.message + " (plan again)" : e.message, "bad"); }
};

$("confirm").onclick = async () => { try { await api("POST", "/v1/confirm", { id: $("confirm").dataset.id }); say("Confirmed.", "ok"); hsay("Kept and saved.", "ok"); refresh().then(fwAfter); } catch (e) { say(e.message, "bad"); hsay(e.message, "bad"); } };
$("rollback").onclick = async () => { if (!confirm("Undo the change and go back to how the box was before?")) return; try { await api("POST", "/v1/rollback"); say("Rolled back.", "ok"); hsay("Undone.", "ok"); refresh().then(fwAfter); } catch (e) { say(e.message, "bad"); hsay(e.message, "bad"); } };
$("refresh").onclick = refresh;

const sync = t => { $("sync").hidden = false; $("sync").textContent = t; };
$("syncst").onclick = async () => { try { const s = await api("GET", "/v1/sync/status"); sync(`this node  ${s.local}\npeer       ${s.peer}\n${s.in_sync ? "in sync" : "DIFFERENT: push the shared sections to bring the peer up to date"}`); } catch (e) { sync(e.message); } };
$("push").onclick = async () => { if (!confirm("Push this node's shared sections (firewall, vpn, dns, monitor, performance) to the peer?")) return; try { const r = await api("POST", "/v1/sync/push", { window_minutes: +$("win").value }); sync(r.changed ? "The peer applied and confirmed the new sections." : "The peer already has them."); } catch (e) { sync(e.message); } };

// R-API-35: the alerts are the Overview's event list: an X for critical, a signal square for a warning, a plain square for info; the plain sentence
// leads and the alert id and subject follow in mono.
const evCls = { critical: "dz-event--blocked", warning: "dz-event--warn", info: "" };
async function loadAlerts() {
  try {
    const r = await api("GET", "/v1/alerts" + ($("alerts-all").checked ? "?all=1" : ""));
    const a = r.alerts || [];
    alertsNow = a.filter(x => x.state === "firing");
    renderStatus();
    if (!a.length) { show("alerts", h("p", { class: "ok tight" }, "No alerts.")); return; }
    show("alerts", h("ul", { class: "dz-events" }, a.map(x => {
      const ack = x.class === "defect" && x.state === "firing" && !x.acked
        ? h("div", { class: "row" }, h("button", { class: "ack sm", "data-id": x.id, "data-subject": x.subject }, "Acknowledge")) : null;
      return h("li", { class: "dz-event " + (evCls[x.severity] || "") }, h("span", { class: "dz-event__mark" }),
        h("div", { class: "dz-event__body" }, h("div", {}, x.reason || x.id), h("div", { class: "dz-event__detail" }, x.id + (x.subject ? " · " + x.subject : "")), ack),
        h("span", { class: "dz-event__time" }, x.state + (x.acked ? ", acked" : "")));
    })));
  } catch (e) { alertsNow = null; show("alerts", h("span", { class: "bad" }, e.message)); }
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

// ---- R-API-26: the home tabs. Each tab edits sections of GET /v1/home; Review plans them with POST /v1/home/plan; Apply and Keep are /v1/apply and
// /v1/confirm, as for any client. Every value is put in an input's value or a text node, never parsed as markup (R-API-7).
let home = null;      // the reply of GET /v1/home
let orig = {};        // section id -> the value as read
let cur = {};         // section id -> the value being edited
let ddnsList = false; // the document has the list form of ddns
let hplanned = null;  // {document, hash} the Apply button applies

// R-API-37: the groups and their sub-tabs, read from the side navigation, the one list of them. The rail (Bento) shows the groups; the side
// navigation shows every group with its sub-tabs, and on a narrow screen only the groups; #subtabs, at the top of the content, shows the open
// group's sub-tabs in every look. A sub-tab marked todo is not built yet: its panel says so. The address is #group/tab (#tab for a group of one).
const GROUPS = [...document.querySelectorAll("#tabs-side .grp")].map(g => ({
  id: g.dataset.group, label: g.querySelector(".gl").textContent,
  tabs: [...g.querySelectorAll("button[data-tab]")].map(b => ({ id: b.dataset.tab, label: b.querySelector(".nl").textContent, todo: b.classList.contains("todo") })),
}));
const TABS = GROUPS.flatMap(g => g.tabs.map(x => x.id));
const groupOf = t => GROUPS.find(g => g.tabs.some(x => x.id === t));
const lastSub = {}; // group id -> the sub-tab last open in it
// groupTab: the sub-tab a group opens on: the one last open, else its first built one
function groupTab(id) {
  const g = GROUPS.find(x => x.id === id);
  if (!g) return "overview";
  return lastSub[id] || (g.tabs.find(x => !x.todo) || g.tabs[0]).id;
}
// tabOfHash reads #group/tab, #tab, or #group (an address from before the groups, #vpn, opens its group)
function tabOfHash(v) {
  const [a, b] = String(v || "").split("/");
  if (b && TABS.includes(b)) return b;
  if (TABS.includes(a)) return a;
  return groupTab(a);
}
let curTab = "overview";
function showTab(t) {
  if (!TABS.includes(t)) t = "overview";
  const from = TABS.find(x => !$("tab-" + x).hidden);
  const oldTitle = $("pagetitle").textContent.replace(/\u00a0/g, " ");
  curTab = t;
  const g = groupOf(t);
  lastSub[g.id] = t;
  // R-API-36: the state (tab, aria-current, hash, title) changes at once; only the picture follows
  const title = g.tabs.find(x => x.id === t).label;
  document.querySelectorAll("#tabs-side button[data-tab]").forEach(b => {
    const on = b.dataset.tab === t;
    b.classList.toggle("on", on); b.classList.toggle("is-active", on);
    if (on) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  });
  document.querySelectorAll("#tabs button[data-group]").forEach(b => {
    const on = b.dataset.group === g.id;
    b.classList.toggle("on", on);
    if (on) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  });
  document.querySelectorAll("#tabs-side .grp").forEach(x => x.classList.toggle("open", x.dataset.group === g.id));
  const sub = $("subtabs");
  sub.hidden = g.tabs.length < 2;
  sub.replaceChildren(...g.tabs.map(x => {
    const b = h("button", { "data-tab": x.id, class: "subtab" + (x.todo ? " todo" : "") + (x.id === t ? " on" : "") }, x.label);
    if (x.id === t) b.setAttribute("aria-current", "true");
    return b;
  }));
  $("eyebrow").textContent = g.label === title ? "Network" : g.label; // Q-WEB-19: the group above the tab's name
  pendingBar();
  if (t === "between") loadRules();
  if (t === "remote" || t === "ipsec" || t === "wireguard") loadVPNStatus();
  const want = "#" + (g.tabs.length > 1 ? g.id + "/" : "") + t;
  if (location.hash !== want) history.replaceState(null, "", want);
  swirlTo(from, t, oldTitle, title);
}
addEventListener("hashchange", () => showTab(tabOfHash(location.hash.slice(1))));

// R-API-36: a tab change whirls the old tab's blocks into the centre, dissolving, and fans the new
// tab's blocks out of it. Web Animations only (the CSP allows no inline style); the browser's
// reduced-motion setting, a first view or a click during the effect swap the tabs at once.
const SWIRL_OUT = 190, SWIRL_IN = 260, SWIRL_STEP = 14, SWIRL_MAX = 36;
const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)");
let swirlGen = 0, swirlRunning = [];
function swapNow(t, title) {
  for (const a of swirlRunning) a.cancel();
  swirlRunning = [];
  for (const x of TABS) $("tab-" + x).hidden = x !== t;
  $("pagetitle").textContent = title;
}
// the blocks of a tab: its children, and the tiles of a container (the bento, a form, a list) one level down
function swirlBlocks(panel) {
  const out = [];
  for (const c of panel.children) {
    if (c.hidden) continue;
    if (c.children.length > 1 && (c.matches(".dz-bento, .dz-grid, .form, ul, ol, tbody, table") || c.tagName === "DIV")) out.push(...[...c.children].filter(k => !k.hidden));
    else out.push(c);
  }
  const vh = innerHeight;
  return out.map(el => ({ el, r: el.getBoundingClientRect() }))
    .filter(b => b.r.height > 0 && b.r.bottom > 0 && b.r.top < vh).slice(0, SWIRL_MAX);
}
// the letters of the title, each its own span so each can spin (text only, never markup)
function swirlLetters(text) {
  const t = $("pagetitle");
  t.replaceChildren(...[...text].map(ch => { const s = document.createElement("span"); s.className = "swirl-ch"; s.textContent = ch === " " ? "\u00a0" : ch; return s; }));
  return [...t.children].map(el => ({ el, r: el.getBoundingClientRect() }));
}
function swirlCentre(panel) {
  const r = panel.getBoundingClientRect();
  const top = Math.max(r.top, 0), bottom = Math.min(r.bottom, innerHeight);
  return { x: r.left + r.width / 2, y: (top + bottom) / 2 };
}
// one block's way between its place and the centre: the offset, a turn whose side fans left or right, a shrink
function swirlPath(b, c, i) {
  const dx = c.x - (b.r.left + b.r.width / 2), dy = c.y - (b.r.top + b.r.height / 2);
  const side = dx > 0 ? 1 : -1;
  const turn = side * (120 + (i % 5) * 30);
  return { at: `translate(${dx * 0.9}px, ${dy * 0.9}px) rotate(${turn}deg) scale(0.15)`, side };
}
function swirlAnimate(blocks, c, outward, delayBase) {
  // a spiral: order by the angle around the centre, so the blocks follow one another round
  const ordered = blocks.map((b, i) => ({ b, a: Math.atan2(b.r.top + b.r.height / 2 - c.y, b.r.left + b.r.width / 2 - c.x) }))
    .sort((p, q) => p.a - q.a).map(p => p.b);
  return ordered.map((b, i) => {
    const p = swirlPath(b, c, i);
    const away = { transform: p.at, opacity: 0, filter: "blur(6px)" };
    const home = { transform: "none", opacity: 1, filter: "blur(0)" };
    const a = b.el.animate(outward ? [home, away] : [away, home], {
      duration: outward ? SWIRL_OUT : SWIRL_IN,
      delay: delayBase + i * SWIRL_STEP * (outward ? 0.5 : 1),
      easing: outward ? "cubic-bezier(.55,0,.9,.4)" : "cubic-bezier(.15,.75,.3,1)",
      fill: outward ? "forwards" : "backwards",
    });
    swirlRunning.push(a);
    return a.finished;
  });
}
function swirlTo(from, to, oldTitle, title) {
  const gen = ++swirlGen;
  if (!from || from === to || look !== "bento" || $("app").hidden || reducedMotion.matches || !Element.prototype.animate) { swapNow(to, title); return; }
  for (const a of swirlRunning) a.cancel();
  swirlRunning = [];
  for (const x of TABS) if (x !== from) $("tab-" + x).hidden = true; // a click mid-swirl: only the one being left stays
  const oldPanel = $("tab-" + from), newPanel = $("tab-" + to);
  oldPanel.hidden = false;
  const c = swirlCentre(oldPanel);
  const out = swirlAnimate(swirlBlocks(oldPanel), c, true, 0).concat(swirlAnimate(swirlLetters(oldTitle), c, true, 0));
  Promise.all(out).then(() => {
    if (gen !== swirlGen) return;
    for (const a of swirlRunning) a.cancel();
    swirlRunning = [];
    oldPanel.hidden = true;
    newPanel.hidden = false;
    const c2 = swirlCentre(newPanel);
    const inn = swirlAnimate(swirlBlocks(newPanel), c2, false, 0).concat(swirlAnimate(swirlLetters(title), c2, false, 40));
    return Promise.all(inn).then(() => { if (gen === swirlGen) swapNow(to, title); });
  }).catch(() => { if (gen === swirlGen) swapNow(to, title); }); // a cancelled animation rejects: settle at once
}
$("tabs").onclick = $("tabs-side").onclick = $("subtabs").onclick = e => {
  const b = e.target.closest("button[data-tab], button[data-group]");
  if (b) showTab(b.dataset.tab || groupTab(b.dataset.group));
};

const hsay = (t, cls) => show("homemsg", t ? h("p", { class: "tight " + (cls || "") }, t) : null);
const clone = v => v === null || v === undefined ? v : JSON.parse(JSON.stringify(v));
const readOnly = () => role === "read" || !!(home && home.managed) || pendingNow;
const isAdmin = () => role === "admin" || role === ""; // a web admin, or an API token (its own scope decides)

// prune drops empty values, so an untouched blank row or field is not a change, and an emptied list removes its key.
function prune(v) {
  if (Array.isArray(v)) { const l = v.map(prune).filter(x => x !== undefined); return l.length ? l : undefined; }
  if (v && typeof v === "object") {
    const o = {};
    for (const k of Object.keys(v)) { const x = prune(v[k]); if (x !== undefined) o[k] = x; }
    return Object.keys(o).length ? o : undefined;
  }
  return v === "" || v === null || v === undefined ? undefined : v;
}
function outValue(id) {
  let v = prune(cur[id]);
  if (id === "time" && v && v.servers) v.servers = v.servers.map(x => Object.keys(x).length === 1 && x.host ? x.host : x); // a plain name stays a plain name
  if (id === "ddns" && v && ddnsList && v.enabled !== false) v = v.names; // keep the document's own form
  return v === undefined ? null : v;
}
const same = (a, b) => JSON.stringify(a === undefined ? null : a) === JSON.stringify(b === undefined ? null : b);
function dirtyIds() { return Object.keys(cur).filter(id => !same(outValue(id), prune(orig[id]) ?? null)); }

const sectionName = id => {
  const m = /^lan\[(.+)\]\.dhcp$/.exec(id);
  if (m) return "Devices (" + m[1] + ")";
  return { "firewall.port_forwards": "Port forwards", "firewall.zones": "Zones", "dns.overrides": "DNS names",
    "dns.upstream": "Name lookups", "ddns": "Dynamic DNS", "hostname": "Name", "prompt": "Login prompt", "time": "Date and time", "wan": "WAN", "ha.vip": "Shared addresses", "vpn": "VPN", "ipsec": "IPsec sites" }[id] || id;
};
function changed() {
  hplanned = null; $("reviewbox").hidden = true;
  const d = dirtyIds();
  $("changes").hidden = !d.length;
  $("dirtylist").textContent = d.map(sectionName).join(", ");
  if (d.length) hsay(""); // an edit clears the last result; a reload keeps "Kept and saved"
}

// One input for one key of obj. f: {k, label, type: text|int|list|select|check, opts, ph, list, wide}
function fieldInput(f, obj) {
  const v = obj[f.k];
  let el;
  if (f.type === "select") {
    const opts = (typeof f.opts === "function" ? f.opts() : f.opts).map(o => Array.isArray(o) ? o : [o, o]);
    if (v !== undefined && v !== null && !opts.some(o => o[0] === String(v))) opts.push([String(v), String(v)]);
    el = h("select", {}, opts.map(([val, lab]) => { const o = h("option", { value: val }, lab); if (String(v ?? "") === val) o.selected = true; return o; }));
  } else if (f.type === "check") {
    el = h("input", { type: "checkbox" });
    el.checked = v === undefined ? !!f.dflt : v === true;
  } else {
    el = h("input", { type: "text", placeholder: f.ph || "", class: f.wide ? "wide" : f.type === "int" ? "num" : "" });
    el.value = v === undefined || v === null ? "" : Array.isArray(v) ? v.join(", ") : String(v);
    if (f.list) el.setAttribute("list", f.list);
  }
  el.disabled = readOnly() || !!f.fixed || (!!f.admin && !isAdmin());
  if (f.label) el.setAttribute("aria-label", f.label);
  const read = () => {
    if (f.type === "check") return el.checked;
    const t = el.value.trim();
    if (f.type === "int") return /^\d+$/.test(t) ? Number(t) : t; // not a number: sent as typed, and the validator says what is wrong
    if (f.type === "list") return t ? t.split(/[\s,]+/).filter(Boolean) : undefined;
    if (f.type === "addr") { const l = t.split(/[\s,]+/).filter(Boolean); return l.length > 1 ? l : (l[0] || undefined); }
    return t || undefined;
  };
  el.addEventListener(f.type === "check" || f.type === "select" ? "change" : "input", () => {
    const x = read();
    if (x === undefined) delete obj[f.k]; else obj[f.k] = x;
    changed();
  });
  return el;
}

// A table of entries: one row each, Add, Remove, and up and down where the order matters.
function listEditor(host, holder, key, fields, opts) {
  opts = opts || {};
  const render = () => {
    const l = Array.isArray(holder[key]) ? holder[key] : [];
    const ro = readOnly();
    const btn = (t, title, fn, dis) => { const b = h("button", { class: "sm", title }, t); b.disabled = ro || dis || (opts.admin && !isAdmin()); b.onclick = () => { fn(); render(); changed(); }; return b; };
    const rows = l.map((item, i) => h("tr", {}, fields.map(f => h("td", {}, fieldInput(f, item))),
      h("td", { class: "acts" },
        opts.ordered ? [btn("↑", "move up", () => { [l[i - 1], l[i]] = [l[i], l[i - 1]]; }, i === 0), btn("↓", "move down", () => { [l[i + 1], l[i]] = [l[i], l[i + 1]]; }, i === l.length - 1)] : null,
        btn("Remove", "remove this line", () => { l.splice(i, 1); }))));
    const add = opts.noAdd ? null : h("button", {}, opts.add || "Add");
    if (add) add.disabled = ro || (opts.admin && !isAdmin());
    if (add) add.onclick = () => { if (!Array.isArray(holder[key])) holder[key] = []; holder[key].push(clone(opts.blank || {})); render(); changed(); };
    host.replaceChildren(
      l.length ? h("table", { class: "ed" }, h("tr", {}, fields.map(f => h("th", { title: f.help || "" }, f.label)), h("th", {})), rows)
        : h("p", { class: "mut tight" }, opts.empty || "None."),
      h("div", { class: "row" }, add));
  };
  render();
}

// Labelled fields of one mapping.
function formEditor(host, obj, fields) {
  host.replaceChildren(h("div", { class: "form" }, fields.map(f => h("label", {}, h("span", {}, f.label), fieldInput(f, obj),
    f.help ? h("small", { class: "mut" }, f.help) : null))));
}

const netNames = () => (home ? home.networks : []).map(n => n.name);
function devicesList() {
  // the reserved devices, offered where an address is asked for
  const dl = h("datalist", { id: "devices" });
  for (const n of netNames()) for (const r of ((cur["lan[" + n + "].dhcp"] || {}).reservations || []))
    if (r && r.ip) dl.append(h("option", { value: r.ip }, (r.hostname || "") + " (" + n + ")"));
  return dl;
}

// wanAddrList offers the box's fixed internet addresses where a port forward's wan_ip is asked for: the WAN's, its more addresses, the pair's shared
// WAN address and more, from the document; and the addresses the WAN and each uplink (R-MWAN-1) have now, from GET /v1/interfaces, so an uplink's
// DHCP address is offered too. loadIfaces rebuilds the list when it has read them.
let ifacesNow = [];
function wanAddrList() {
  const dl = h("datalist", { id: "wanaddrs" }), seen = new Set();
  const add = (a, what) => {
    if (typeof a !== "string" || !/^[0-9a-f.:]+\/\d+$/i.test(a)) return;
    const ip = a.split("/")[0];
    if (/^fe80:/i.test(ip)) return; // a link-local address is no internet address
    if (!seen.has(ip)) { seen.add(ip); dl.append(h("option", { value: ip }, what)); }
  };
  const w = orig.wan || {}, v = orig["ha.vip"] || {};
  add(w.address, "WAN"); for (const a of w.secondary || []) add(a, "WAN");
  add(v.wan, "shared WAN"); for (const a of v.secondary || []) add(a, "shared");
  for (const i of ifacesNow) if (i.role === "WAN" || (i.role || "").startsWith("uplink")) for (const a of i.addresses || []) add(a, i.name + ", " + i.role);
  return dl;
}

function renderHome() {
  if (!home) return;
  $("readonly").hidden = !readOnly();
  $("readonly").textContent = home.managed ? home.managed
    : role === "read" ? "Your user may look but not change anything."
    : pendingNow ? "Keep or undo the change on trial before making another." : "";
  $("review").disabled = readOnly();

  const fw = $("ed-forwards");
  fw.replaceChildren(fwByHost(), devicesList(), wanAddrList(), h("div", {}));
  listEditor(fw.lastChild, cur, "firewall.port_forwards", [
    { k: "proto", label: "Protocol", type: "select", opts: ["tcp", "udp"] },
    { k: "port", label: "Internet port", type: "int", ph: "443 or 6881-6889", help: "one port, or a range: first-last" },
    { k: "to", label: "To device", ph: "192.168.10.20", list: "devices", help: "the device's address on its zone" },
    { k: "to_port", label: "Device port", type: "int", ph: "same", help: "the port on the device; for a range, its first port (the range keeps its length)" },
    { k: "wan_ip", label: "Only on address", ph: "any", list: "wanaddrs", help: "only this internet address of the box" },
  ], { blank: { proto: "tcp" }, add: "Add a port forward", empty: "No port is open to the internet." });

  listEditor($("ed-between"), cur, "firewall.zones", [
    { k: "from", label: "From", type: "select", opts: () => ["", ...netNames()] },
    { k: "to", label: "To", type: "select", opts: () => ["", ...netNames()] },
    { k: "action", label: "Then", type: "select", opts: [["allow", "allow"], ["deny", "block"]] },
  ], { ordered: true, blank: { action: "allow" }, add: "Add a rule", empty: "No rule: every zone is kept apart from the others." });

  const dev = $("ed-devices");
  dev.replaceChildren();
  for (const n of home.networks) {
    const id = "lan[" + n.name + "].dhcp";
    if (!cur[id] || typeof cur[id] !== "object") cur[id] = {};
    const form = h("div", {}), res = h("div", {});
    dev.append(h("section", {}, h("h2", {}, "Zone " + n.name + " ", h("span", { class: "mut" }, n.address || "")), form, h("h3", {}, "Devices with fixed addresses (DHCP leases)"), res));
    formEditor(form, cur[id], [
      { k: "enabled", label: "Hand out addresses (DHCP)", type: "check" },
      { k: "range", label: "Addresses handed out", ph: "first - last", wide: true },
      { k: "lease_time", label: "Lease time (seconds)", type: "int", ph: "default" },
    ]);
    listEditor(res, cur[id], "reservations", [
      { k: "hostname", label: "Name", ph: "printer" },
      { k: "mac", label: "MAC address", ph: "aa:bb:cc:dd:ee:ff" },
      { k: "ip", label: "Address", ph: "outside the handed-out range" },
    ], { add: "Add a device", empty: "None." });
  }

  if (!cur["dns.overrides"] || typeof cur["dns.overrides"] !== "object") cur["dns.overrides"] = {};
  listEditor($("ed-hosts"), cur["dns.overrides"], "hosts", [
    { k: "name", label: "Name", ph: "nas.internal", wide: true },
    { k: "address", label: "Address", type: "addr", ph: "192.168.10.20", list: "devices" },
    { k: "only", label: "Only for networks", type: "list", ph: "all" },
  ], { add: "Add a name", empty: "None." });
  listEditor($("ed-zones"), cur["dns.overrides"], "zones", [
    { k: "zone", label: "Name", ph: "ads.example.com", wide: true },
    { k: "action", label: "Block with", type: "select", opts: [["", "(forward it)"], ["nxdomain", "no such name"], ["refuse", "refused"], ["address", "this address"]] },
    { k: "address", label: "Address", ph: "with: this address" },
    { k: "forward", label: "Or forward to", type: "list", ph: "server addresses" },
    { k: "only", label: "Only for networks", type: "list", ph: "all" },
  ], { blank: { action: "nxdomain" }, add: "Add a name", empty: "None." });
  if (!cur["dns.upstream"] || typeof cur["dns.upstream"] !== "object") cur["dns.upstream"] = {};
  formEditor($("ed-upstream"), cur["dns.upstream"], [
    { k: "mode", label: "Look names up", type: "select", opts: [["", "(default: from the root servers)"], ["recurse", "from the root servers"], ["forward", "through these servers"]] },
    { k: "servers", label: "Servers", type: "list", ph: "9.9.9.9, 149.112.112.112", wide: true },
    { k: "dnssec", label: "DNSSEC", type: "select", opts: [["", "(default: validate)"], ["validate", "validate"], ["off", "off"]] },
  ]);

  const dd = $("ed-ddns");
  const form = h("div", {}), names = h("div", {});
  dd.replaceChildren(form, names);
  formEditor(form, cur.ddns, [{ k: "enabled", label: "Keep the names up to date", type: "check", dflt: true }]);
  listEditor(names, cur.ddns, "names", [
    { k: "provider", label: "Provider", type: "select", opts: () => ["", ...(home.ddns_providers || [])] },
    { k: "name", label: "Name", ph: "gw.example.net", wide: true },
    { k: "zone", label: "Zone", ph: "looked up" },
    { k: "secret_file", label: "Key file", ph: "/etc/dmz/ddns/…", help: "where the key is kept; set the key below" },
    { k: "ttl", label: "TTL", type: "int", ph: "300" },
  ], { add: "Add a name", empty: "None." });

  // Q-WEB-16, R-API-28: the System tab. The hostname is a node key (node.yml): the review says so and the apply carries node_writable.
  formEditor($("ed-hostname"), cur, [
    { k: "hostname", label: "Host name", ph: "gw1.example.net", wide: true, help: "one name (fw1) or a full name (gw1.example.net): lowercase letters, digits, hyphens and dots" },
    { k: "prompt", label: "Login prompt shows", type: "select", opts: [["", "the short name (the default)"], ["full", "the full name"]],
      help: "what a shell on the box shows; this box only" },
  ]);
  renderTZ();
  listEditor($("ed-timeservers"), cur.time, "servers", [
    { k: "host", label: "Server", ph: "pool.ntp.org", wide: true },
    { k: "pool", label: "A pool", type: "check" },
    { k: "nts", label: "NTS", type: "check", help: "authenticated time (the server must offer it)" },
  ], { add: "Add a server", empty: "None: the default servers." });

  // Q-WEB-16, R-API-29: the Node tab. The WAN and the VIPs are node keys only an administrator may change; the device name and match stay as they are.
  if (!cur.wan || typeof cur.wan !== "object") cur.wan = {};
  const w = cur.wan;
  formEditor($("ed-wan"), w, [
    { k: "name", label: "Interface", fixed: true, help: "the port, as matched by its MAC address" },
    { k: "address", label: "Address", ph: "dhcp or 203.0.113.2/29", admin: true, help: "dhcp: from the provider; or a fixed address with its prefix" },
    { k: "gateway", label: "Gateway", ph: "203.0.113.1", admin: true, help: "with a fixed address: the provider's router" },
    { k: "dns", label: "DNS servers", type: "list", ph: "9.9.9.9, 149.112.112.112", wide: true, admin: true, help: "for the box itself" },
    { k: "secondary", label: "More addresses", type: "list", ph: "none", wide: true, admin: true, help: "extra fixed addresses on the WAN" },
  ]);
  $("vipbox").hidden = home.sections["ha.vip"] === null || home.sections["ha.vip"] === undefined;
  if (!$("vipbox").hidden) {
    if (!cur["ha.vip"] || typeof cur["ha.vip"] !== "object") cur["ha.vip"] = {};
    const v = cur["ha.vip"];
    const vf = h("div", {}), zf = h("div", {});
    show("ed-vip", vf, home.networks.length > 1 ? [h("h3", {}, "The other networks"), zf] : null); // show, not replaceChildren: that writes a null as "null"
    formEditor(vf, v, [
      { k: "wan", label: "WAN", ph: "203.0.113.3/29", admin: true, help: "the address the world sees" },
      { k: "lan", label: "First network", ph: "192.168.10.1/24", admin: true, help: "the gateway of " + (home.networks[0] ? home.networks[0].name : "the first network") },
      { k: "lan6", label: "First network, IPv6", ph: "none", admin: true },
      { k: "secondary", label: "More", type: "list", ph: "none", wide: true, admin: true },
    ]);
    if (home.networks.length > 1) {
      if (!v.zones || typeof v.zones !== "object") v.zones = {};
      formEditor(zf, v.zones, home.networks.slice(1).map(n => ({ k: n.name, label: n.name, type: "list", ph: "192.168.20.1/24", admin: true })));
    }
  }

  renderVPN();
  renderOverview();
  loadKeys();
  loadSystem();
  loadIfaces();
}

// Q-WEB-16, R-API-31: the VPN tab. The tunnels and their peers are the vpn section (an endpoint is edited, a peer removed); a new peer is made by the box.
function vpnTunnels(v) {
  const out = [];
  for (const g of Object.keys(v || {})) for (const t of ((v[g] && v[g].tunnels) || [])) if (t && t.name && !t.ipsec && !isSiteTunnel(t)) out.push(t);
  return out;
}
function renderVPN() {
  if (!cur.vpn || typeof cur.vpn !== "object") cur.vpn = {};
  const ts = vpnTunnels(cur.vpn);
  const host = $("ed-vpn");
  host.replaceChildren();
  if (!ts.length) host.append(h("p", { class: "mut tight" }, "No WireGuard tunnel is set up. An administrator adds one with dmzctl vpn."));
  for (const t of ts) {
    const form = h("div", {}), peers = h("div", {});
    host.append(h("h3", {}, "Tunnel " + t.name + " ", h("span", { class: "mut" }, t.address || "")),
      h("p", { class: "mut tight small" }, "Zone " + vpnZoneOf(t) + ": " + polText(t.policy) + " Changed with ", h("span", { class: "tag" }, "dmzctl vpn policy"), "."), form, peers);
    formEditor(form, t, [
      { k: "endpoint", label: "Reached at", ph: "gw.example.net:51820", wide: true, help: "the name (your Dynamic DNS name) and port devices connect to" },
      { k: "listen_port", label: "Port", type: "int", ph: "51820" },
    ]);
    listEditor(peers, t, "peers", [
      { k: "name", label: "Device", fixed: true },
      { k: "ip", label: "Address", fixed: true },
      { k: "public_key", label: "Key", fixed: true },
    ], { noAdd: true, empty: "No device yet." });
  }
  const saved = vpnTunnels(orig.vpn); // a device is added to a tunnel the box already has
  $("vpntunnel").replaceChildren(...saved.map(t => h("option", { value: t.name }, t.name)));
  $("vpnadd").disabled = readOnly() || !saved.length;
  renderSites();
  renderSiteForm("wireguard"); renderSiteForm("ipsec");
}

function qrSvg(q) {
  const g = svgEl("svg", { viewBox: `-4 -4 ${q.size + 8} ${q.size + 8}`, class: "qr", role: "img", "aria-label": "WireGuard configuration as a QR code" });
  let d = "";
  q.rows.forEach((row, y) => { for (let x = 0; x < row.length; x++) if (row[x] === "1") d += `M${x} ${y}h1v1h-1z`; });
  g.append(svgEl("path", { d }));
  return g;
}

$("vpnadd").onclick = async () => {
  if (dirtyIds().length) { hsay("Apply or discard the other changes first: the new device is added to the configuration as it is on the box.", "bad"); return; }
  const name = $("vpnname").value.trim();
  if (!name) { hsay("Give the device a name.", "bad"); return; }
  let r;
  try { r = await api("POST", "/v1/vpn/client", { base: home.base, tunnel: $("vpntunnel").value, name }); }
  catch (e) { show("vpnnew", e.body && e.body.errors ? errBox("bad", "Not possible as it is:", e.body.errors) : h("p", { class: "bad tight" }, e.message)); return; }
  $("vpnname").value = "";
  const dl = h("a", { href: URL.createObjectURL(new Blob([r.conf], { type: "text/plain" })), download: r.name + ".conf" }, "Save " + r.name + ".conf");
  const eff = h("div", { id: "vpneff" }), files = h("div", { id: "vpnfiles" });
  const ap = h("button", { class: "d" }, "Apply");
  ap.disabled = !!r.plan.error;
  ap.onclick = async () => {
    try {
      await api("POST", "/v1/apply", { document: r.document, hash: r.plan.hash, window_minutes: +$("hwin").value, save: true });
      show("vpnnew", h("p", { class: "ok tight" }, r.name + " is added on trial: keep the change above, then connect with the app."));
      await refresh();
    } catch (e) { hsay(e.message, "bad"); }
  };
  show("vpnnew", h("h3", {}, r.name + " (" + r.address + ") on " + r.tunnel), h("div", { class: "row" }, qrSvg(r.qr), h("pre", {}, r.conf)), h("div", { class: "row" }, dl),
    eff, files, h("div", { class: "row" }, ap, h("span", { class: "mut" }, "The code and the file are not shown again.")));
  showPlan(r.plan, "vpneff", "vpnfiles");
};

// Q-WEB-17, R-API-32, R-API-33: site-to-site tunnels. A WireGuard site is a peer with remote_prefixes in a tunnel of its own (as `dmzctl vpn site add` makes
// it); an IPsec site is an entry of ipsec.tunnels. Both are edited here in their sections; a new one is made by the box (POST /v1/vpn/site), which also says
// what the other end must configure (GET /v1/vpn/site/NAME). A BGP site and a certificate tunnel are shown, not edited: they are dmzctl's.
const isSitePeer = p => !!p && Array.isArray(p.remote_prefixes) && p.remote_prefixes.length > 0;
const isSiteTunnel = t => !!t && Array.isArray(t.peers) && t.peers.length > 0 && t.peers.every(isSitePeer);

// dirSelect edits a policy default; a missing one is deny (R-CFG-27).
function dirSelect(obj, key, label, ro) {
  const el = h("select", { "aria-label": label }, [["allow", "allowed"], ["deny", "blocked"]].map(([v, l]) => {
    const o = h("option", { value: v }, l); if ((obj[key] || "deny") === v) o.selected = true; return o;
  }));
  el.disabled = readOnly() || ro;
  el.onchange = () => { obj[key] = el.value; changed(); };
  return el;
}

function directions(name, toObj, toKey, fromObj, fromKey, ro) {
  return h("div", { class: "form" },
    h("label", {}, h("span", {}, "Our networks to " + name), dirSelect(toObj, toKey, "our networks to " + name, ro)),
    h("label", {}, h("span", {}, name + " to our networks"), dirSelect(fromObj, fromKey, name + " to our networks", ro)));
}

function siteCard(name, kind, body, note, remove) {
  const other = h("button", { class: "sm" }, "Settings for the other end");
  other.onclick = () => showRemote(name, kind === "IPsec" ? "ipsec" : "wireguard");
  const rm = h("button", { class: "sm" }, "Remove");
  rm.disabled = readOnly() || !remove;
  rm.onclick = () => {
    if (!confirm("Remove the site " + name + "? Its tunnel goes when the change is applied.")) return;
    remove(); renderSites(); changed();
  };
  return h("div", {}, h("h3", {}, name + " ", h("span", { class: "mut" }, kind)), body,
    note ? h("p", { class: "mut tight" }, note) : null, h("div", { class: "row" }, other, rm));
}

// R-API-38: the sites of each kind on their own sub-tab, VPN → WireGuard and VPN → IPsec
function renderSites() {
  if (!cur.ipsec || typeof cur.ipsec !== "object") cur.ipsec = {};
  let cards = [];
  const vpn = cur.vpn || {};
  for (const g of Object.keys(vpn)) {
    const ns = vpn[g];
    for (const t of (ns && Array.isArray(ns.tunnels) ? ns.tunnels : [])) {
      if (!isSiteTunnel(t)) continue;
      for (const p of t.peers) {
        const bgp = p.routing === "bird";
        const body = h("div", {});
        formEditor(body, p, [
          { k: "remote_prefixes", label: "Its networks", type: "list", wide: true, ph: "10.20.0.0/24", fixed: bgp, help: "reached through the tunnel" },
          { k: "endpoint", label: "Reached at", ph: "none: it connects to us", fixed: bgp, help: "the site's host:port; empty when it connects to this box" },
          { k: "public_key", label: "Its key", fixed: true },
        ]);
        if (!p.policy && (!t.policy || typeof t.policy !== "object")) t.policy = {};
        const pol = p.policy || t.policy;
        if (!pol.inbound || typeof pol.inbound !== "object") pol.inbound = {};
        body.append(directions(p.name, pol.inbound, "default", pol, "default", bgp));
        const rules = (pol.rules || []).length + (pol.inbound.rules || []).length;
        const note = bgp ? "Routed with BGP (AS " + p.bgp_asn + "): change it with dmzctl vpn site."
          : rules ? "It has " + rules + " policy rule" + (rules > 1 ? "s" : "") + " too: see dmzctl vpn policy show " + t.name + "." : "";
        cards.push(siteCard(p.name, "WireGuard, tunnel " + t.name, body, note, bgp ? null : () => {
          t.peers.splice(t.peers.indexOf(p), 1);
          if (!t.peers.length) ns.tunnels.splice(ns.tunnels.indexOf(t), 1);
        }));
      }
    }
  }
  $("ed-sites-wireguard").replaceChildren(...(cards.length ? cards : [h("p", { class: "mut tight" }, "No WireGuard site yet.")]));
  cards = [];
  const list = Array.isArray(cur.ipsec.tunnels) ? cur.ipsec.tunnels : [];
  for (const x of list) {
    if (!x || !x.name) continue;
    const cert = !(x.auth && x.auth.psk_file);
    const body = h("div", {});
    formEditor(body, x, [
      { k: "peer", label: "Its address", ph: "198.51.100.7 or vpn.example.com", fixed: cert },
      { k: "peer_networks", label: "Its networks", type: "list", wide: true, ph: "10.20.0.0/24", fixed: cert, help: "reached through the tunnel" },
      { k: "local_networks", label: "Our networks", type: "list", wide: true, ph: "192.168.10.0/24", fixed: cert, help: "what the site may be reached for" },
      { k: "initiate", label: "This box starts it", type: "check", dflt: true, fixed: cert },
    ]);
    if (!x.inbound || typeof x.inbound !== "object") x.inbound = {};
    if (!x.outbound || typeof x.outbound !== "object") x.outbound = {};
    body.append(directions(x.name, x.inbound, "default", x.outbound, "default", cert));
    const rules = (x.inbound.rules || []).length + (x.outbound.rules || []).length;
    const note = cert ? "Signed with certificates: change it with dmzctl or the configuration."
      : (rules ? "It has policy rules too: see the ipsec section of the configuration. " : "") + "Its key is the file " + x.auth.psk_file + ": an administrator replaces it under IPsec keys.";
    cards.push(siteCard(x.name, "IPsec", body, note, cert ? null : () => { list.splice(list.indexOf(x), 1); }));
  }
  $("ed-sites-ipsec").replaceChildren(...(cards.length ? cards : [h("p", { class: "mut tight" }, "No IPsec site yet.")]), h("div", { id: "sitekeys" }));
  loadSiteKeys();
}

async function showRemote(name, kind) {
  const at = "siteremote-" + kind;
  let r;
  try { r = await api("GET", "/v1/vpn/site/" + encodeURIComponent(name)); }
  catch (e) { show(at, h("p", { class: "bad tight" }, e.status === 404 ? name + " is not saved yet: apply and keep the change first." : e.message)); return; }
  show(at, h("h3", {}, "What " + name + " must set up"), h("pre", {}, r.remote),
    h("p", { class: "mut tight" }, r.kind === "ipsec" ? "The key is not shown: the other side must have the same one." : "Put the site's own private key where the file says."));
}

// The IPsec keys: set or not (GET /v1/secrets, never the content); an administrator replaces one. A new key reaches the tunnel at the next apply.
async function loadSiteKeys() {
  const want = new Set(((orig.ipsec && orig.ipsec.tunnels) || []).map(x => x && x.auth && x.auth.psk_file).filter(Boolean));
  if (!want.size) return;
  let list;
  try { list = (await api("GET", "/v1/secrets")).secrets || []; } catch (e) { return; }
  const rows = list.filter(x => want.has(x.path)).map(x => {
    const inp = h("input", { type: "password", autocomplete: "off", placeholder: "a new key replaces the old one", "aria-label": "key for " + x.path });
    const b = h("button", {}, x.set ? "Replace" : "Set");
    b.disabled = !isAdmin();
    b.onclick = async () => {
      const v = inp.value; inp.value = "";
      if (!v) return;
      try {
        await api("PUT", "/v1/secrets/" + encodeURIComponent(x.key), { value: v, force: !!x.set });
        hsay("The key " + x.path + " is set. The tunnel uses it at the next apply.", "ok"); loadSiteKeys();
      } catch (e) { hsay(e.message, "bad"); }
    };
    return h("tr", {}, h("td", {}, h("span", { class: "tag" }, x.path)), h("td", { class: x.set ? "ok" : "warn" }, x.set ? "set" : "not set"),
      h("td", {}, isAdmin() ? h("span", { class: "row" }, inp, b) : null));
  });
  if (rows.length) show("sitekeys", h("h3", {}, "IPsec keys"), h("table", {}, rows),
    isAdmin() ? null : h("p", { class: "mut tight" }, "Only an administrator may set a key."));
}

// A strong key made in the browser: 32 random bytes as base64.
function newKey() {
  const b = new Uint8Array(32);
  crypto.getRandomValues(b);
  return btoa(String.fromCharCode(...b));
}

// renderSiteForm makes the new-site form of one kind (R-API-33), on that kind's sub-tab
function renderSiteForm(k) {
  const lab = (t, el, help) => h("label", {}, h("span", {}, t), el, help ? h("small", { class: "mut" }, help) : null);
  const inp = (ph, wide) => h("input", { type: "text", placeholder: ph || "", autocomplete: "off", class: wide ? "wide" : "" });
  const kind = { value: k }, at = id => id + "-" + k;
  const name = inp("branch"), nets = inp("10.20.0.0/24", true);
  const pub = inp("the site's WireGuard public key", true), ep = inp("branch.example.net:51820");
  const peer = inp("198.51.100.7 or vpn.example.com"), locals = inp("all our networks", true);
  const init = h("input", { type: "checkbox" }); init.checked = true;
  const key = h("input", { type: "text", autocomplete: "off", placeholder: "paste the other side's key, or make one", class: "wide" });
  let made = "";
  const gen = h("button", { class: "sm" }, "Make a key");
  gen.onclick = () => { made = key.value = newKey(); };
  key.oninput = () => { made = ""; };
  const to = { d: "allow" }, from = { d: "deny" };
  const dirs = h("div", { class: "form" },
    lab("Our networks to the site", dirSelect(to, "d", "our networks to the site", false)),
    lab("The site to our networks", dirSelect(from, "d", "the site to our networks", false)));
  const wg = h("div", { class: "form" }, lab("Its public key", pub, "from the site's WireGuard"), lab("Reached at", ep, "host:port; empty when the site connects to us"));
  const ip = h("div", { class: "form" }, lab("Its address", peer), lab("Our networks", locals, "empty: all of them"), lab("This box starts it", init),
    lab("Key", h("span", { class: "row" }, key, gen), "the same on both sides; at least 16 characters"));
  const go = h("button", { class: "p" }, "Review the new site");
  go.disabled = readOnly() || (k === "ipsec" && !isAdmin());
  const list = t => t.split(/[\s,]+/).filter(Boolean);
  go.onclick = async () => {
    if (dirtyIds().length) { hsay("Apply or discard the other changes first: the site is added to the configuration as it is on the box.", "bad"); return; }
    if (kind.value === "ipsec" && !isAdmin()) { hsay("Only an administrator adds an IPsec site: it stores a key on the box.", "bad"); return; }
    const req = { base: home.base, kind: kind.value, name: name.value.trim(), networks: list(nets.value), to_site: to.d, from_site: from.d };
    if (kind.value === "wireguard") Object.assign(req, { public_key: pub.value.trim(), endpoint: ep.value.trim() });
    else Object.assign(req, { peer: peer.value.trim(), local_networks: list(locals.value), initiate: init.checked, psk: key.value });
    let r;
    try { r = await api("POST", "/v1/vpn/site", req); }
    catch (e) { show(at("sitenew"), e.body && e.body.errors ? errBox("bad", "Not possible as it is:", e.body.errors) : h("p", { class: "bad tight" }, e.message)); return; }
    const shown = made; made = ""; key.value = "";
    const eff = h("div", { id: at("siteeff") }), files = h("div", { id: at("sitefiles") });
    const ap = h("button", { class: "d" }, "Apply");
    ap.disabled = !!r.plan.error;
    ap.onclick = async () => {
      try {
        await api("POST", "/v1/apply", { document: r.document, hash: r.plan.hash, window_minutes: +$("hwin").value, save: true });
        show(at("sitenew"), h("p", { class: "ok tight" }, r.name + " is added on trial: keep the change above. Below is what the other end must set up."));
        await refresh();
        showRemote(r.name, k);
      } catch (e) { hsay(e.message, "bad"); }
    };
    show(at("sitenew"), h("h3", {}, r.name + (r.address ? " (" + r.address + ")" : "")),
      r.kind === "ipsec" ? h("p", { class: "mut tight" }, r.key_stored ? "The key is stored on the box as " + r.key_file + "." : "No key given: set " + r.key_file + " below once the site is kept, then apply again.") : null,
      shown ? [h("p", { class: "warn tight" }, "Give the other side this key now. It is not shown again:"), h("pre", {}, shown)] : null,
      eff, files, h("div", { class: "row" }, ap));
    showPlan(r.plan, at("siteeff"), at("sitefiles"));
  };
  $(at("siteform")).replaceChildren(h("div", { class: "form" }, lab("Name", name, "letters, digits and hyphens"), lab("Its networks", nets, "what is reached through the tunnel, comma separated")),
    k === "wireguard" ? wg : ip, dirs, h("div", { class: "row" }, go));
}

async function loadIfaces() {
  let r;
  try { r = await api("GET", "/v1/interfaces"); } catch (e) { show("ifaces", h("span", { class: "bad" }, e.message)); return; }
  const st = { up: "ok", down: "bad" };
  ifacesNow = r.interfaces || [];
  if ($("wanaddrs")) $("wanaddrs").replaceWith(wanAddrList());
  show("ifaces", h("table", {}, h("tr", {}, ["Interface", "Used as", "State", "Addresses", "MAC"].map(t => h("th", {}, t))),
    r.interfaces.map(i => h("tr", {}, h("td", {}, h("span", { class: "tag" }, i.name)), h("td", {}, i.role || h("span", { class: "mut" }, "not used")),
      h("td", { class: st[i.state] || "mut" }, i.state), h("td", {}, i.addresses.join(", ")), h("td", { class: "mut" }, i.mac || "")))));
}

// Q-TIME-2: without time.tz the box uses the zone its /etc/localtime names (GET /v1/system); the dropdown's empty choice says which, so it opens on
// it with nothing to apply. The zones are the ones the browser knows; a value the document has that is not among them (a POSIX rule) is kept as one
// more choice by fieldInput.
let localZone = "";
function renderTZ() {
  const zones = Intl.supportedValuesOf ? Intl.supportedValuesOf("timeZone").filter(z => z !== "UTC") : [];
  const none = localZone ? "The box's zone, " + localZone.replaceAll("_", " ") + " (its /etc/localtime)" : "UTC (the default)";
  formEditor($("ed-tz"), cur.time, [{ k: "tz", label: "Time zone", type: "select", opts: [["", none], ...zones.map(z => [z, z.replaceAll("_", " ")])],
    help: "every program on the box gets it" }]);
}

async function loadSystem() {
  let v;
  try { v = await api("GET", "/v1/system"); } catch (e) { show("sysclock", h("span", { class: "bad" }, e.message)); return; }
  $("host").textContent = v.hostname || ""; // Q-WEB-19, R-API-35: the page head names the box
  document.title = (v.hostname ? v.hostname + " · " : "") + "dmzd";
  let when = new Date(v.now).toUTCString(), zone = "UTC";
  try { when = new Date(v.now).toLocaleString(undefined, { timeZone: v.tz, dateStyle: "full", timeStyle: "medium" }); zone = v.tz; } catch (e) {} // a POSIX rule is not a zone the browser knows
  const c = v.clock;
  localZone = v.local_zone || "";
  renderTZ();
  show("sysclock", h("p", { class: "tight" }, "The box's time: ", h("b", {}, when), " (", h("span", { class: "tag" }, zone), ")"),
    h("p", { class: "tight " + (c.error ? "warn" : c.synchronised ? "ok" : "bad") },
      c.error ? c.error : c.synchronised ? "Synchronised to " + c.source + " (stratum " + c.stratum + ", " + Math.abs(c.offset_seconds * 1000).toFixed(1) + " ms off)"
        : "Not synchronised: no time server answers. Check the servers below and the internet connection."));
}

// Q-WEB-16, R-SEC-52: the provider keys the DynDNS names use. Their presence comes from GET /v1/secrets (never the content); a web user of role admin may
// write one with PUT /v1/secrets/KEY. The value goes from a password field to the request and the field is cleared: the page never keeps or shows it.
async function loadKeys() {
  const want = new Set(((orig.ddns && (Array.isArray(orig.ddns) ? orig.ddns : orig.ddns.names)) || []).map(n => n && n.secret_file).filter(Boolean));
  if (!want.size) { show("ddnskeys", h("span", { class: "mut" }, "No name uses a key yet.")); return; }
  let list;
  try { list = (await api("GET", "/v1/secrets")).secrets || []; }
  catch (e) { show("ddnskeys", h("span", { class: "mut" }, e.status === 403 ? "Your user may not see which keys are set." : e.message)); return; }
  const rows = list.filter(x => want.has(x.path)).map(x => {
    let set = null;
    if (role === "admin" || role === "") {
      const inp = h("input", { type: "password", autocomplete: "off", placeholder: x.set ? "a new key replaces the old one" : "the provider's key", "aria-label": "key for " + x.path });
      const b = h("button", {}, x.set ? "Replace" : "Set");
      b.onclick = async () => {
        const v = inp.value; inp.value = "";
        if (!v) return;
        try { await api("PUT", "/v1/secrets/" + encodeURIComponent(x.key), { value: v, force: !!x.set }); hsay("The key for " + x.path + " is set.", "ok"); loadKeys(); }
        catch (e) { hsay(e.message, "bad"); }
      };
      set = h("span", { class: "row" }, inp, b);
    }
    return h("tr", {}, h("td", {}, h("span", { class: "tag" }, x.path)), h("td", { class: x.set ? "ok" : "warn" }, x.set ? "set" : "not set"), h("td", {}, set));
  });
  show("ddnskeys", rows.length ? h("table", {}, rows) : h("span", { class: "mut" }, "Apply the names first: the box asks for the keys the saved configuration uses."),
    role === "admin" || role === "" ? null : h("p", { class: "mut tight" }, "Only an administrator may set a key."));
}

// An IPv4 address as a number, or null; a CIDR (or an interface address with its prefix) as [network, mask], or null.
function ip4(a) {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(String(a || "").trim());
  return m ? m.slice(1).reduce((n, o) => n * 256 + Number(o), 0) : null;
}
function net4(c) {
  const [a, p] = String(c || "").split("/"), n = ip4(a), len = Number(p);
  if (n === null || !(len >= 0 && len <= 32)) return null;
  const mask = len ? (0xffffffff << (32 - len)) >>> 0 : 0;
  return [(n & mask) >>> 0, mask];
}
const inNet4 = (a, nw) => { const n = ip4(a); return n !== null && nw !== null && ((n & nw[1]) >>> 0) === nw[0]; };

// fwGroups is the port forwards by LAN host: a WAN port forwarded for tcp and for udp to the same place is one port (a forward names one
// protocol, so the migrator writes a *Sense TCP/UDP rule as two). ports counts each host's ports once.
function fwGroups(fw) {
  const by = new Map();
  for (const f of fw) {
    if (!f || typeof f !== "object") continue;
    const to = String(f.to || "?"), k = String(f.port) + (f.to_port && String(f.to_port) !== String(f.port) ? " → " + f.to_port : "");
    if (!by.has(to)) by.set(to, new Map());
    const m = by.get(to);
    if (!m.has(k)) m.set(k, new Set());
    m.get(k).add(f.proto || "tcp");
  }
  const groups = [...by].map(([to, m]) => ({ to, ports: [...m].map(([p, pr]) => ({ p, protos: [...pr].sort().join("+") })).sort((a, b) => parseInt(a.p, 10) - parseInt(b.p, 10)) }))
    .sort((a, b) => (ip4(a.to) || 0) - (ip4(b.to) || 0));
  return { groups, ports: groups.reduce((n, g) => n + g.ports.length, 0) };
}
// fwByHost is the Port forwards tab's summary of what the box forwards now, by host, tcp and udp of one port merged (fwGroups).
function fwByHost() {
  const g = fwGroups(orig["firewall.port_forwards"] || []);
  if (!g.ports) return null;
  const mono = t => h("span", { class: "dz-mono" }, t);
  return h("div", { class: "fwbyhost" }, h("p", { class: "tight" }, g.ports + (g.ports === 1 ? " port" : " ports") + " on " + g.groups.length + (g.groups.length === 1 ? " host" : " hosts") + " open to the internet now:"),
    h("table", {}, h("tr", {}, ["To", "Ports"].map(t => h("th", {}, t))),
      g.groups.map(x => h("tr", {}, h("td", {}, mono(x.to)), h("td", {}, x.ports.map((p, i) => [i ? ", " : "", mono(p.p), " ", h("span", { class: "mut small" }, p.protos)]))))));
}
// zoneVIP is the shared address a zone's clients use on a pair (R-HA-19): vip.lan for the first zone, the zone's first in vip.zones for the rest.
function zoneVIP(n, i) {
  const v = orig["ha.vip"];
  if (!v || typeof v !== "object") return "";
  if (i === 0) return v.lan || "";
  const z = v.zones && v.zones[n.name];
  return Array.isArray(z) && z.length ? String(z[0]) : "";
}

function renderOverview() {
  // R-API-35: one row per zone; on a pair its shared address first, this node's own beside it. A subnet the zone serves through a relay
  // (R-DHCP-10) is a row under it, marked as served through the relay, not as a zone; a reservation counts in the subnet that holds its address,
  // as Kea places it (R-DHCP-13), and one in none of them in the zone's own row
  let fixed = 0, dhcpNets = 0;
  const mono = t => h("span", { class: "dz-mono" }, t);
  const rows = [];
  for (const n of home.networks) {
    const d = orig["lan[" + n.name + "].dhcp"] || {};
    const res = (d.reservations || []).filter(r => r && typeof r === "object");
    const relays = Array.isArray(d.relay_subnets) ? d.relay_subnets.filter(r => r && typeof r === "object") : [];
    const counts = relays.map(r => res.filter(x => inNet4(x.ip, net4(r.subnet))).length);
    const own = res.length - counts.reduce((a, b) => a + b, 0);
    if (d.enabled) dhcpNets += 1 + relays.length;
    fixed += res.length;
    const vip = zoneVIP(n, home.networks.indexOf(n));
    rows.push(h("tr", {}, h("td", {}, n.name), h("td", {}, vip ? [mono(vip), " ", h("span", { class: "mut small", title: "this node's own address" }, (n.address || "").split("/")[0])] : mono(n.address || "")),
      h("td", {}, d.enabled ? mono(d.range || "on") : h("span", { class: "mut" }, "off")), h("td", {}, String(own))));
    relays.forEach((r, i) => rows.push(h("tr", { class: "ovrelay" }, h("td", {}, h("span", { class: "mut small" }, "↳ served through " + (r.via || "?"))),
      h("td", {}, mono(r.subnet || "")), h("td", {}, d.enabled ? mono(r.range || "") : h("span", { class: "mut" }, "off")), h("td", {}, String(counts[i])))));
  }
  show("ovnets", h("table", {}, h("tr", {}, ["Zone", "Address", "DHCP range", "Fixed"].map(t => h("th", {}, t))), rows));
  $("ovfixed").textContent = String(fixed);
  $("ovfixedcap").textContent = dhcpNets ? "on " + dhcpNets + (dhcpNets === 1 ? " network" : " networks") + " with DHCP" : "No network hands out addresses.";
  renderNode(); renderStatus();
}

// ---- R-API-35: the bento's status block and node tile, from the status, the alerts and the home sections the page has read. Real values only:
// a value the page has not read is "–".
let statusNow = null;  // {pending, ha, version} of GET /v1/status, or {error}
let alertsNow = null;  // the firing alerts of GET /v1/alerts
function renderNode() {
  const host = home && typeof orig.hostname === "string" && orig.hostname ? orig.hostname : "–";
  $("ovhostname").textContent = host; $("tkhost").textContent = host;
  $("ovnets-n").textContent = home ? String(home.networks.length).padStart(2, "0") : "–";
  const fact = (k, v) => h("div", {}, h("dt", {}, k), h("dd", {}, v));
  show("ovfacts", fact("Version", statusNow && statusNow.version ? statusNow.version : "–"), fact("Mode", statusNow && !statusNow.error ? (statusNow.ha ? haMode(statusNow.ha) : "single") : "–"),
    fact("Signed in", $("who").textContent || "–"));
}
// haMode says what this node of a pair is doing (R-API-17): its role, and active, standby or held (R-HA-59) from the VRRP state and the hold.
function haMode(ha) {
  const doing = ha.hold && ha.hold.on ? "held" : { MASTER: "active", BACKUP: "standby", FAULT: "fault" }[ha.state] || "starting";
  return "HA pair · " + (ha.role ? ha.role + ", " : "") + doing;
}
function renderStatus() {
  const crit = (alertsNow || []).filter(x => x.severity === "critical");
  const fg = home ? fwGroups(orig["firewall.port_forwards"] || []) : null, fw = fg ? fg.ports : null;
  const now = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  let kind = "", label = "Network status · " + now, state = "…", text = "", side = null;
  const num = (n, k) => h("div", { class: "dz-status__num" }, h("span", { class: "dz-status__value" }, String(n)), h("span", { class: "dz-status__key" }, k));
  if (statusNow && statusNow.error) {
    kind = "bad"; state = "Can't reach dmzd"; text = "The page could not read the box's status (" + statusNow.error + "). It tries again on its own.";
  } else if (statusNow && statusNow.pending) {
    kind = "warn"; label = "Change on trial · undone at " + new Date(statusNow.pending.deadline).toLocaleTimeString();
    state = "Confirm changes"; text = "A change is running on trial. Check that everything still works, then keep it; without that the box undoes it by itself.";
    side = h("div", { class: "row" }, h("button", { class: "p", id: "ovkeep" }, "Keep it"), h("button", { id: "ovundo" }, "Undo"));
  } else if (crit.length) {
    kind = "bad"; state = "Needs attention";
    text = crit.length + (crit.length === 1 ? " critical alert is" : " critical alerts are") + " firing: " + (crit[0].reason || crit[0].id) + ".";
    side = num(crit.length, crit.length === 1 ? "Critical alert" : "Critical alerts");
  } else if (statusNow && alertsNow) {
    // R-HA-59: a held node says so, as information (Q-HA-60: info, not a warning): it carries no traffic until someone releases it on the box.
    const held = statusNow.ha && statusNow.ha.hold && statusNow.ha.hold.on;
    state = held ? "Held" : "Protected";
    text = (held ? "This node is held: it brings up none of the shared addresses, also after a reboot, and its peer carries the traffic. Run dmzctl ha hold off on the box to release it. " : "") + (alertsNow.length ? alertsNow.length + (alertsNow.length === 1 ? " alert is" : " alerts are") + " firing, none critical." : "No alert is firing.") +
      (fw === null ? "" : fw ? " " + fw + (fw === 1 ? " port" : " ports") + " on " + fg.groups.length + (fg.groups.length === 1 ? " host" : " hosts") + (fw === 1 ? " is" : " are") + " open to the internet." : " No port is open to the internet.");
    side = [num(alertsNow.length, "Alerts firing"), fw === null ? null : num(fw, "Ports open")];
  } else if (statusNow) {
    state = "Running"; text = "The box answers; its alerts are not read yet.";
  }
  $("ovstatus").className = "dz-status" + (kind ? " dz-status--" + kind : "");
  $("ovstlabel").textContent = label; $("ovstate").textContent = state; $("ovsttext").textContent = text;
  show("ovstnums", side);
}
$("ovstatus").onclick = e => {
  if (e.target.closest("#ovkeep")) $("confirm").click();
  else if (e.target.closest("#ovundo")) $("rollback").click();
};
// pendingBar shows the yellow bar of a change on trial, or of a box the page cannot read, on every tab but the Overview, whose status block says it (R-API-26).
function pendingBar() {
  const s = statusNow || {};
  $("pendingbar").hidden = !(s.pending || s.error) || curTab === "overview";
}

// ---- R-API-27: the landing view. GET /v1/overview is the last hour the box sampled itself; the charts are SVG made with DOM calls (R-API-7).
const SVG = "http://www.w3.org/2000/svg";
function svgEl(tag, attrs) { const e = document.createElementNS(SVG, tag); for (const k of Object.keys(attrs || {})) e.setAttribute(k, attrs[k]); return e; }
function fmtRate(b) {
  const bits = b * 8;
  return bits >= 1e9 ? (bits / 1e9).toFixed(2) + " Gbit/s" : bits >= 1e6 ? (bits / 1e6).toFixed(1) + " Mbit/s" : bits >= 1e3 ? Math.round(bits / 1e3) + " kbit/s" : Math.round(bits) + " bit/s";
}
function fmtBytes(b) {
  const u = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return (i ? b.toFixed(1) : String(Math.round(b))) + " " + u[i];
}
const lastOf = s => { for (let i = s.length - 1; i >= 0; i--) if (s[i] !== null) return s[i]; return null; };
const peakOf = s => Math.max(0, ...s.filter(v => v !== null));
// spark draws series [{data, cls}] on one scale (max, or the highest value); a null leaves a gap.
// hist draws the hour as square columns, one a minute (the highest sample in it): into the home in ink, out of it in ink-2, on one scale (top). A minute
// with no reading leaves a gap. SVG made with DOM calls (R-API-7).
function hist(into, outof, top, label) {
  const B = 60, n = Math.max(into.length, outof.length), H = 20;
  const g = svgEl("svg", { viewBox: `0 0 ${B} ${H}`, preserveAspectRatio: "none", class: "dz-hist", role: "img", "aria-label": label });
  const binMax = (s, i) => { let m = null; for (let j = Math.floor(i * n / B); j < Math.floor((i + 1) * n / B); j++) if (s[j] !== null && s[j] !== undefined) m = Math.max(m ?? 0, s[j]); return m; };
  for (let i = 0; i < B; i++) {
    [[into, 0, "in"], [outof, 0.45, "out"]].forEach(([s, dx, cls]) => {
      const v = binMax(s, i);
      if (v === null) return;
      const hh = Math.max(0.6, Math.min(v / top, 1) * H);
      g.append(svgEl("rect", { x: (i + dx).toFixed(2), y: (H - hh).toFixed(2), width: "0.45", height: hh.toFixed(2), class: cls }));
    });
  }
  return g;
}
function fmtRateParts(b) {
  const bits = b * 8;
  return bits >= 1e9 ? [(bits / 1e9).toFixed(2), "Gbit/s"] : bits >= 1e6 ? [(bits / 1e6).toFixed(1), "Mbit/s"] : bits >= 1e3 ? [String(Math.round(bits / 1e3)), "kbit/s"] : [String(Math.round(bits)), "bit/s"];
}
// cells is the design's cell meter: 20 squares, the share filled in ink (R-API-35).
function cells(frac, label) {
  const on = Math.round(Math.max(0, Math.min(1, frac || 0)) * 20);
  return h("div", { class: "dz-cells", role: "img", "aria-label": label }, Array.from({ length: 20 }, (_, i) => h("span", i < on ? { class: "is-on" } : {})));
}
const meterRow = (k, v, frac, label, bad) => h("div", { class: "dz-meter" }, h("span", { class: "dz-meter__k" }, k), h("span", { class: "dz-meter__v" + (bad ? " bad" : "") }, v), cells(frac, label));

// ovRows (R-API-27, report-163): one row per sampled zone. rx is what the network sends to the box, so into the home is the internet side's rx and a
// home zone's tx. The internet side is every row marked `internet` (the WAN and each uplink); with more than one, each is named by its interface.
function ovRows(zones) {
  const n = zones.filter(z => z.internet).length;
  return zones.map(z => {
    const inet = !!z.internet;
    const into = inet ? z.rx_bytes_per_second : z.tx_bytes_per_second, outof = inet ? z.tx_bytes_per_second : z.rx_bytes_per_second;
    const label = !inet ? z.zone : n > 1 ? "Internet (" + z.iface + ")" : "Internet";
    return { z, inet, label, into, outof, li: lastOf(into), lo: lastOf(outof), peak: Math.max(peakOf(into), peakOf(outof)) };
  });
}

async function loadOverview() {
  let v;
  try { v = await api("GET", "/v1/overview"); }
  catch (e) {
    const msg = e.status === 503 ? "This box does not sample traffic and load." : e.message, cls = e.status === 503 ? "mut" : "bad";
    show("ovzones", h("span", { class: cls }, msg)); show("ovhost", h("span", { class: cls }, msg));
    $("ovconn").textContent = $("ovinet").textContent = "–"; $("ovconncap").textContent = $("ovinetcap").textContent = "";
    return;
  }
  const last = v.times.length ? v.times[v.times.length - 1] : 0;
  $("tktime").textContent = last ? new Date(last * 1000).toLocaleTimeString() : "–";
  if (!v.times.length) { show("ovzones", h("span", { class: "mut" }, "The first numbers come in a few seconds after the box starts.")); }
  else {
    const rows = ovRows(v.zones), inet = rows.filter(r => r.inet);
    const top = Math.max(1e-9, ...rows.map(r => r.peak));
    show("ovzones", rows.map(r => h("div", { class: "dz-bars__row", title: r.z.iface + ": peak " + fmtRate(r.peak) + " in the last hour" },
      h("span", {}, h("span", { class: "dz-pill dz-pill--zone" + (r.z.zone.toLowerCase() === "dmz" ? " dz-pill--dmz" : "") }, r.label)),
      hist(r.into, r.outof, top, r.label + " traffic, the last hour"),
      h("span", { class: "dz-bars__v" }, "↓ " + (r.li === null ? "–" : fmtRate(r.li)) + " ↑ " + (r.lo === null ? "–" : fmtRate(r.lo))))));
    // "Internet now" is the sum over the internet side; with uplinks the caption names the members that carry new connections (GET /v1/uplinks, R-MWAN-8)
    const sum = k => inet.some(r => r[k] !== null) ? inet.reduce((a, r) => a + (r[k] || 0), 0) : null;
    const li = sum("li"), lo = sum("lo");
    if (li !== null) { const [n, u] = fmtRateParts(li); $("ovinet").textContent = n; $("ovinetcap").textContent = u + " down, " + (lo === null ? "–" : fmtRate(lo)) + " up"; }
    else { $("ovinet").textContent = "–"; $("ovinetcap").textContent = inet.length ? "No reading yet." : "The box samples no internet side."; }
    if (li !== null && inet.length > 1) {
      try {
        const act = ((await api("GET", "/v1/uplinks")).uplinks || []).filter(u => u.active).map(u => u.name);
        if (act.length) $("ovinetcap").textContent += ", new connections over " + act.join(" and ");
      } catch (e) { /* the sum stands without the names */ }
    }
  }
  const cpu = lastOf(v.cpu_percent), mem = lastOf(v.memory_used_bytes), ct = lastOf(v.conntrack_entries);
  $("ovconn").textContent = ct === null ? "–" : Math.round(ct).toLocaleString();
  $("ovconncap").textContent = v.conntrack_max ? "tracked now, of at most " + v.conntrack_max.toLocaleString() : "tracked now";
  show("ovhost",
    meterRow("CPU", cpu === null ? "–" : Math.round(cpu) + " %, peak " + Math.round(peakOf(v.cpu_percent)) + " %", (cpu || 0) / 100, "CPU " + Math.round(cpu || 0) + " percent"),
    meterRow("Memory", mem === null ? "–" : fmtBytes(mem) + " of " + fmtBytes(v.memory_total_bytes), (mem || 0) / (v.memory_total_bytes || 1), "memory used"),
    v.disks.map(d => meterRow(d.path, fmtBytes(d.used_bytes) + " of " + fmtBytes(d.size_bytes), d.used_bytes / (d.size_bytes || 1),
      d.path + " " + Math.round(100 * d.used_bytes / (d.size_bytes || 1)) + " percent used", d.used_bytes > 0.9 * d.size_bytes)));
}

// ---- R-FW-57, R-FW-60 (Q-FW-21): the rules by interface. GET /v1/firewall/rules gives one list per interface as `dmzctl fw rules` prints it; a
// user rule is added, changed, moved or deleted by its id through POST /v1/firewall/edit, which answers the edited document and its plan; the
// apply is the usual one with its window. Fixed rows, presets and the default are read only here; hits come from the rule's named counter.
let fw = null, fwPlanned = null;
const fwSay = (m, cls) => show("fwmsg", m ? h("p", { class: "tight " + (cls || "") }, m) : null);
// fwName names an interface as the page does: a zone by its name (Q-WEB-20 point 1), the internet side as Internet, never only the NIC.
function fwNames(lists) {
  const inet = lists.filter(l => l.kind === "wan" || l.kind === "uplink").length, m = {};
  for (const l of lists) if (l.kind === "wan") m.wan = inet > 1 ? "Internet (" + l.interface + ")" : "Internet"; // a preset's `to: wan`
  for (const l of lists) m[l.interface] = l.kind === "zone" ? (l.zone || l.interface) : l.kind === "wan" || l.kind === "uplink" ? (inet > 1 ? "Internet (" + l.interface + ")" : "Internet") : l.interface;
  return m;
}
function fwTitle(l, names) {
  const what = l.kind === "zone" ? "Zone " + names[l.interface] : l.kind === "interface" ? "Interface " + l.interface : l.kind === "loopback" ? "Loopback " + l.interface : names[l.interface];
  return [what + " ", h("span", { class: "mut" }, [l.kind === "zone" && names[l.interface] === l.interface ? "" : l.interface, ...(l.networks || [])].filter(Boolean).join(" · "))];
}
const fwEnd = (v, names) => v === "self" ? "this box" : v === "any" ? "any" : String(v).split(", ").map(x => { const n = x.startsWith("!"), y = n ? x.slice(1) : x; return (n ? "not " : "") + (names[y] || y); }).join(", ");
async function fwHits() {
  const out = {};
  try {
    const t = await api("GET", "/metrics", undefined, true);
    for (const m of t.matchAll(/^dmz_nft_counter_packets_total\{[^}]*name="([^"]+)"[^}]*\} (\S+)$/gm)) out[m[1]] = +m[2];
  } catch (e) { /* no hits shown */ }
  return out;
}
async function loadRules() {
  try { fw = await api("GET", "/v1/firewall/rules"); }
  catch (e) { fw = null; show("fwlists", h("span", { class: "bad" }, e.message)); return; }
  if (!fw.lists) { show("fwlists", h("span", { class: "mut" }, "The configuration on disk does not resolve, so the lists cannot be shown.")); return; }
  const hits = await fwHits();
  renderRules(hits);
}
// fwValue is the rule as the document writes it, from the add/change form; empty fields are left out so the defaults apply (R-FW-54).
function fwPorts(v) {
  const one = x => /^\d+$/.test(x) ? +x : x;
  const p = v.split(",").map(x => x.trim()).filter(Boolean);
  return p.length > 1 ? p.map(one) : p.length ? one(p[0]) : undefined;
}
function fwList(v) { const p = v.split(",").map(x => x.trim()).filter(Boolean); return p.length > 1 ? p : p[0]; }
function ruleForm(iface, rule, names, done) {
  const r = rule || { interface: iface, action: "pass", proto: "any" };
  const opt = (v, t, cur) => h("option", Object.assign({ value: v }, String(cur) === v ? { selected: "" } : {}), t);
  const sel = (list, cur) => h("select", {}, list.map(([v, t]) => opt(v, t, cur)));
  const txt = (v, ph) => h("input", { value: v === undefined ? "" : Array.isArray(v) ? v.join(", ") : String(v), placeholder: ph });
  const f = {
    action: sel([["pass", "pass"], ["block", "block (silently)"], ["reject", "reject"]], r.action),
    proto: sel([["any", "any"], ["tcp", "tcp"], ["udp", "udp"], ["tcp/udp", "tcp/udp"], ["icmp", "icmp (IPv4)"], ["ipv6-icmp", "ipv6-icmp"]], r.proto || "any"),
    from: txt(r.from, "any"), to: txt(r.to, "any, self, a zone, an address"), ports: txt(r.ports, "443, 8000-8080"), comment: txt(r.comment, ""),
    enabled: h("input", Object.assign({ type: "checkbox" }, r.enabled === false ? {} : { checked: "" })),
  };
  const lab = (t, el) => h("label", { class: "fwf" }, h("span", { class: "mut small" }, t), el);
  const ok = h("button", {}, rule ? "Review the change" : "Review the rule"), no = h("button", { class: "ghost" }, "Cancel");
  ok.onclick = () => {
    const v = Object.assign({}, rule || {}, { interface: r.interface, action: f.action.value, proto: f.proto.value });
    for (const k of ["from", "to"]) { const x = fwList(f[k].value); if (x === undefined || x === "any") delete v[k]; else v[k] = x; }
    const p = fwPorts(f.ports.value); if (p === undefined) delete v.ports; else v.ports = p;
    if (f.comment.value.trim()) v.comment = f.comment.value.trim(); else delete v.comment;
    if (f.enabled.checked) delete v.enabled; else v.enabled = false;
    if (v.proto === "any") delete v.proto;
    fwEdit(rule ? { op: "change", id: rule.id, value: v } : { op: "add", value: v });
  };
  no.onclick = done;
  const zones = Object.keys(names).map(i => h("option", { value: i }, names[i]));
  const dl = h("datalist", { id: "fwends-" + iface }, h("option", { value: "self" }, "this box"), h("option", { value: "any" }), zones);
  f.from.setAttribute("list", dl.id); f.to.setAttribute("list", dl.id);
  return h("div", { class: "fwform" }, dl, lab("Then", f.action), lab("Protocol", f.proto), lab("From", f.from), lab("To", f.to), lab("Ports", f.ports),
    lab("Comment", f.comment), lab("On", f.enabled), h("div", { class: "row" }, ok, no));
}
function renderRules(hits) {
  const names = fwNames(fw.lists), byId = {};
  (fw.rules || []).forEach((r, i) => { if (r.id) byId[r.id] = i; });
  const ro = readOnly();
  show("fwlists", fw.lists.map(l => {
    if (l.kind === "loopback") // Q-NET-12: the box's own address, no rules of its own
      return h("section", { class: "fwlist" }, h("h3", {}, fwTitle(l, names)),
        h("p", { class: "mut tight" }, "The box's own address. Nothing arrives on a loopback: a rule for it is on the interface the traffic comes in on, to this address or to this box."));
    const users = l.rows.filter(r => r.origin.startsWith("rule "));
    const formBox = h("div", {});
    const rows = l.rows.map(r => {
      const fixed = r.origin.startsWith("fixed"), dflt = r.origin.startsWith("default"), preset = r.origin.startsWith("preset "), user = r.origin.startsWith("rule ");
      let origin = r.origin;
      if (preset) origin = [h("span", { class: "tag" }, "preset"), " " + r.origin.slice(7)];
      else if (dflt) origin = "default: blocked and logged";
      else if (user) origin = r.origin.slice(5);
      const ctl = h("td", { class: "fwctl" });
      const ek = fwExpandable(l, r);
      if (ek && !ro) {
        const x = h("button", { class: "ghost sm", title: "turn this preset into ordinary rules you can change" }, "Expand");
        x.onclick = () => {
          if (confirm("Turn the preset " + ek + " of " + l.zone + " into ordinary rules? They accept the same traffic, and you review the change first."))
            fwExpand({ key: ek, zone: l.zone });
        };
        ctl.append(x);
      }
      if (user && !ro) {
        if (!r.id) ctl.append(h("span", { class: "mut small", title: "Give it an id in the configuration to change it here" }, "no id"));
        else {
          const k = users.indexOf(r), b = (t, title, fn, off) => { const x = h("button", { class: "ghost sm", title }, t); x.disabled = !!off; x.onclick = fn; return x; };
          const mv = j => fwEdit({ op: "move", id: r.id, at: byId[users[j].id] });
          ctl.append(b("↑", "earlier", () => mv(k - 1), k === 0 || !users[k - 1].id), b("↓", "later", () => mv(k + 1), k === users.length - 1 || !users[k + 1].id),
            b("Change", "change this rule", () => formBox.replaceChildren(ruleForm(l.interface, fw.rules[byId[r.id]], names, () => formBox.replaceChildren()))),
            b("Delete", "delete this rule", () => { if (confirm("Delete rule " + r.id + "?")) fwEdit({ op: "delete", id: r.id }); }));
        }
      }
      const hit = r.counter && hits[r.counter] !== undefined ? hits[r.counter].toLocaleString() : "";
      return h("tr", { class: fixed || dflt ? "fwfixed" : r.disabled ? "fwoff" : user ? "fwuser" : "fwpreset" },
        h("td", {}, r.num ? String(r.num) : ""), h("td", {}, r.action === "-" ? "" : r.action), h("td", {}, r.proto === "-" ? "" : r.proto),
        h("td", {}, r.from === "-" ? "" : fwEnd(r.from, names)), h("td", {}, r.to === "-" ? "" : fwEnd(r.to, names)), h("td", {}, r.ports === "-" ? "" : r.ports),
        h("td", { class: "num" }, hit), h("td", {}, origin, r.disabled ? h("span", { class: "mut" }, " (off)") : ""), ctl);
    });
    const add = h("button", { class: "ghost sm" }, "Add a rule");
    add.onclick = () => formBox.replaceChildren(ruleForm(l.interface, null, names, () => formBox.replaceChildren()));
    return h("section", { class: "fwlist" }, h("h3", {}, fwTitle(l, names)),
      h("table", { class: "fwtable" }, h("tr", {}, ["#", "Then", "Protocol", "From", "To", "Ports", "Hits", "Why", ""].map(c => h("th", {}, c))), rows),
      ro ? null : h("div", { class: "row" }, add), formBox);
  }));
}
// fwExpandable is the preset key a row's Expand button sends, or "": only the rows R-FW-58 expands, on a zone's list (local_ports, and the
// dns part of lan_to_local; the rest of lan_to_local stays a preset).
function fwExpandable(l, r) {
  if (l.kind !== "zone" || !l.zone) return "";
  if (r.origin === "preset local_ports") return "local_ports";
  if (r.origin === "preset lan_to_local: dns") return "lan_to_local";
  return "";
}
function fwEdit(req) { return fwReview("/v1/firewall/edit", Object.assign({ base: fw.base, kind: "rule" }, req)); }
function fwExpand(req) { return fwReview("/v1/firewall/expand", Object.assign({ base: fw.base }, req)); } // R-FW-58
async function fwReview(path, body) {
  fwPlanned = null; $("fwreview").hidden = true; fwSay("");
  try {
    const r = await api("POST", path, body);
    showPlan(r.plan, "fweffects", "fwfiles");
    $("fwreview").hidden = false; $("fwapply").disabled = !!r.plan.error;
    if (!r.plan.error) fwPlanned = { document: r.document, hash: r.plan.hash };
    fwSay((r.summary ? r.summary + " " : "") + "This is what would change. Nothing has changed on the box yet.", "mut");
  } catch (e) {
    if (e.body && e.body.errors) show("fwmsg", errBox("bad", "Not possible as it is:", e.body.errors));
    else if (e.body && e.body.stale) { fwSay(e.message + " The lists are read again.", "bad"); loadRules(); }
    else fwSay(e.message, "bad");
  }
}
// fwAfter reads the lists again once a change on trial is kept or undone: the lists are of the document on disk (R-FW-57).
function fwAfter() { if (curTab === "between") { fwSay(""); loadRules(); loadHome(); } }
$("fwcancel").onclick = () => { fwPlanned = null; $("fwreview").hidden = true; fwSay(""); };
$("fwapply").onclick = async () => {
  if (!fwPlanned) return;
  try {
    await api("POST", "/v1/apply", { document: fwPlanned.document, hash: fwPlanned.hash, window_minutes: +$("fwwin").value, save: true });
    fwPlanned = null; $("fwreview").hidden = true;
    fwSay("Applied and on trial: keep it with the bar above, or it is undone by itself. The list shows the change once it is kept.", "warn");
    await refresh(); loadRules();
  } catch (e) { fwSay(e.status === 409 ? e.message + " (review again)" : e.message, "bad"); }
};

// ---- Q-WEB-20 point 2, R-API-38: VPN → Remote Access, IPsec and WireGuard, each headed by what GET /v1/vpn/status sees now: the devices, or the
// sites of that kind, with their state. A tunnel is named by its VPN namespace, the zone of Q-WEB-20 point 3, never by a
// host-side link; its policy is shown read only until rules can name the zone (R-FW-61).
// vpnZoneOf is the namespace a tunnel of the document ends in: its group, or group-name for a tunnel with isolate (R-CFG-40).
function vpnZoneOf(t) {
  for (const g of Object.keys(cur.vpn || {})) if (((cur.vpn[g] || {}).tunnels || []).includes(t)) return t.isolate ? g + "-" + t.name : g;
  return "?";
}
// polText says a tunnel's policy (R-VPN-16 to R-VPN-20) in words: what its devices may reach, then the default.
function polText(p) {
  p = p || {};
  const rule = r => (r.action === "permit" ? "may reach " : "may not reach ") + (Array.isArray(r.to) ? r.to.join(", ") : r.to || "anything")
    + (r.proto ? " (" + r.proto + (r.ports ? " " + [].concat(r.ports).join(", ") : "") + ")" : "");
  const plain = (p.rules || []).filter(r => r.action === "permit" && !r.proto && typeof r.to === "string").map(r => r.to);
  const rs = (plain.length ? ["may reach " + plain.join(", ")] : []).concat((p.rules || []).filter(r => !(r.action === "permit" && !r.proto && typeof r.to === "string")).map(rule));
  return (rs.length ? rs.join("; ") + "; anything else " : "everything ") + ((p.default || "deny") === "allow" ? "allowed." : "blocked.");
}
const ago = sec => sec < 90 ? Math.round(sec) + " s" : sec < 5400 ? Math.round(sec / 60) + " min" : sec < 172800 ? Math.round(sec / 3600) + " h" : Math.round(sec / 86400) + " days";
function peerState(t, p, now) {
  if (!t.running) return h("span", { class: "bad" }, "tunnel not running");
  if (p.connected) return h("span", { class: "ok" }, p.site ? "up" : "connected");
  return h("span", { class: "mut" }, p.handshake ? "last seen " + ago(now - p.handshake) + " ago" : "never connected");
}
async function loadVPNStatus() {
  let v;
  try { v = await api("GET", "/v1/vpn/status"); }
  catch (e) {
    for (const k of ["vpnremote-now", "vpnsites-now-ipsec", "vpnsites-now-wireguard"]) show(k, h("span", { class: "bad" }, e.message));
    return;
  }
  const now = Date.now() / 1000, devs = [], sites = [];
  for (const t of v.tunnels) {
    if (t.kind === "ipsec") { sites.push({ t, ipsec: t.ipsec }); continue; }
    for (const p of t.peers) (p.site ? sites : devs).push({ t, p });
  }
  const cell = x => h("td", {}, x), num = x => h("td", { class: "num" }, x);
  show("vpnremote-now", devs.length ? h("table", { class: "fwtable" }, h("tr", {}, ["Device", "Zone", "Address", "State", "From", "In", "Out"].map(c => h("th", {}, c))),
    devs.map(({ t, p }) => h("tr", {}, cell(p.name), cell(t.namespace), cell(p.address), cell(peerState(t, p, now)), cell(p.endpoint || ""),
      num(fmtBytes(p.rx_bytes)), num(fmtBytes(p.tx_bytes))))) : h("span", { class: "mut" }, "No device is set up."));
  const siteTable = list => h("table", { class: "fwtable" }, h("tr", {}, ["Site", "Kind", "Zone", "State", "Since", "In", "Out"].map(c => h("th", {}, c))),
    list.map(s => {
      if (s.ipsec) {
        const i = s.ipsec, st = i.error ? h("span", { class: "bad", title: i.error }, "unknown") : h("span", { class: i.state === "up" ? "ok" : i.state === "down" ? "bad" : "mut" }, i.state);
        return h("tr", { title: i.proposal || "" }, cell(s.t.name), cell("IPsec, " + i.peer), cell(s.t.namespace), cell(st),
          cell(i.child_seconds ? "rekeyed " + ago(i.child_seconds) + " ago" : ""), num(fmtBytes(i.bytes_in || 0)), num(fmtBytes(i.bytes_out || 0)));
      }
      const p = s.p;
      return h("tr", { title: p.address }, cell(p.name), cell("WireGuard"), cell(s.t.namespace), cell(peerState(s.t, p, now)),
        cell(p.handshake ? "handshake " + ago(now - p.handshake) + " ago" : ""), num(fmtBytes(p.rx_bytes)), num(fmtBytes(p.tx_bytes)));
    }));
  const ips = sites.filter(x => x.ipsec), wgs = sites.filter(x => !x.ipsec);
  show("vpnsites-now-ipsec", ips.length ? siteTable(ips) : h("span", { class: "mut" }, "No IPsec site is set up."));
  show("vpnsites-now-wireguard", wgs.length ? siteTable(wgs) : h("span", { class: "mut" }, "No WireGuard site is set up."));
}

async function loadHome() {
  loadFiles();
  try {
    home = await api("GET", "/v1/home");
  } catch (e) {
    home = null;
    show("ovnets", h("span", { class: "bad" }, e.status === 404 ? "This dmzd has no settings pages." : e.message));
    return;
  }
  orig = {}; cur = {};
  for (const id of Object.keys(home.sections)) { orig[id] = home.sections[id]; cur[id] = clone(home.sections[id]); }
  ddnsList = Array.isArray(cur.ddns);
  if (ddnsList) cur.ddns = { names: cur.ddns };
  if (!cur.ddns || typeof cur.ddns !== "object") cur.ddns = {};
  if (!cur.time || typeof cur.time !== "object") cur.time = {};
  if (Array.isArray(cur.time.servers)) cur.time.servers = cur.time.servers.map(x => typeof x === "string" ? { host: x } : x);
  orig.time = orig.time && Array.isArray(orig.time.servers) ? { ...orig.time, servers: orig.time.servers.slice() } : orig.time;
  hplanned = null; $("reviewbox").hidden = true;
  renderHome(); changed();
}

$("discard").onclick = () => { if (confirm("Forget the changes not applied?")) { loadHome(); hsay(""); } };

$("review").onclick = async () => {
  const sections = {};
  for (const id of dirtyIds()) sections[id] = outValue(id);
  hplanned = null; $("reviewbox").hidden = true;
  try {
    const r = await api("POST", "/v1/home/plan", { base: home.base, sections });
    showPlan(r.plan, "heffects", "hfiles");
    $("reviewbox").hidden = false;
    $("happly").disabled = !!r.plan.error;
    if (!r.plan.error) hplanned = { document: r.document, hash: r.plan.hash, node: !!r.node_writable, peer: !!r.peer_vip };
    // R-API-30: a VIP change is planned on the other node of the pair too, and applied there right after this one
    const pe = r.peer_plan ? (r.peer_plan.effects || []) : [];
    show("hpeer", r.peer_plan ? [h("h3", {}, "On the other node of the pair"), pe.length ? h("ul", {}, pe.map(e => h("li", {}, e))) : h("p", { class: "ok" }, "Nothing to change.")] : null);
    hsay("This is what would change. Nothing has changed on the box yet.", "mut");
  } catch (e) {
    if (e.body && e.body.errors) show("homemsg", errBox("bad", "Not possible as it is:", e.body.errors));
    else if (e.body && e.body.stale) show("homemsg", h("p", { class: "bad tight" }, e.message));
    else hsay(e.message, "bad");
  }
};

$("happly").onclick = async () => {
  if (!hplanned) return;
  try {
    const r = await api("POST", "/v1/apply", { document: hplanned.document, hash: hplanned.hash, window_minutes: +$("hwin").value, save: true, node_writable: hplanned.node, peer_vip: hplanned.peer });
    hplanned = null; $("reviewbox").hidden = true; $("changes").hidden = true;
    hsay("");
    await refresh();
  } catch (e) { hsay(e.status === 409 ? e.message + " (review again)" : e.message, "bad"); }
};

// R-API-37: the stored look, once every declaration above exists (setLook shows the tab, which reads the page state)
setLook((() => { try { return localStorage.getItem("dmzd.look"); } catch (e) { return null; } })());
start();
setInterval(() => { if (!$("app").hidden) { loadAlerts(); refresh(); } }, 15000);
setInterval(() => { if (!$("app").hidden && !$("tab-overview").hidden) loadOverview(); }, 10000);
setInterval(() => { if (!$("app").hidden && ["remote", "ipsec", "wireguard"].includes(curTab)) loadVPNStatus(); }, 15000); // R-API-38
