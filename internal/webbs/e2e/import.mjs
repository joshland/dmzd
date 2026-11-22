// SPDX-License-Identifier: GPL-2.0-only
// Drives headless Chromium over the DevTools protocol for the import page test (R-WEB-16):
//   node import.mjs CHROMIUM URL COOKIE_NAME COOKIE_VALUE EXPORT_FILE [leave]
// Opens URL/import, picks EXPORT_FILE, waits for the result and prints JSON: the status line, the gateway.yml text, every network request the
// page made (method, url, whether it had a body) and the console errors. Needs node 22+ (global WebSocket and fetch).
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const [, , chromium, base, cookieName, cookieValue, exportFile, mode] = process.argv;
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'webbs-e2e-'));
const proc = spawn(chromium, [...(process.getuid && process.getuid() === 0 ? ['--no-sandbox'] : []), '--headless=new', '--disable-gpu', '--remote-debugging-port=0', '--user-data-dir=' + profile, 'about:blank'],
  { stdio: ['ignore', 'ignore', 'pipe'] });

const wsURL = await new Promise((resolve, reject) => {
  let buf = '';
  proc.stderr.on('data', d => { buf += d; const m = buf.match(/DevTools listening on (ws:\/\/\S+)/); if (m) resolve(m[1]); });
  proc.on('exit', () => reject(new Error('chromium exited: ' + buf.slice(-300))));
  setTimeout(() => reject(new Error('chromium did not start')), 20000);
});

const ws = new WebSocket(wsURL);
await new Promise((r, j) => { ws.onopen = r; ws.onerror = j; });
let id = 0; const pending = new Map(); const events = [];
ws.onmessage = ev => {
  const m = JSON.parse(ev.data);
  if (m.id && pending.has(m.id)) { const [res, rej] = pending.get(m.id); pending.delete(m.id); m.error ? rej(new Error(m.error.message)) : res(m.result); }
  else if (m.method) { events.push(m); }
};
const send = (method, params = {}, sessionId) => new Promise((res, rej) => {
  const i = ++id; pending.set(i, [res, rej]);
  ws.send(JSON.stringify({ id: i, method, params, sessionId }));
});

let evalJSsafe = async () => '';
const out = { status: '', yaml: '', requests: [], errors: [] };
try {
  const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
  const S = (m, p) => send(m, p, sessionId);
  await S('Network.enable'); await S('Page.enable'); await S('Runtime.enable'); await S('DOM.enable'); await S('Log.enable');
  const u = new URL(base);
  await S('Network.setCookie', { name: cookieName, value: cookieValue, domain: u.hostname, path: '/', httpOnly: true });
  await S('Page.navigate', { url: base + '/import' });
  const until = async (fn, what, ms = 30000) => {
    const t0 = Date.now();
    for (;;) { const v = await fn(); if (v) return v; if (Date.now() - t0 > ms) throw new Error('timeout: ' + what); await new Promise(r => setTimeout(r, 100)); }
  };
  evalJSsafe = async () => JSON.stringify({ status: await evalJS("document.getElementById('status').textContent"), warn: await evalJS("(document.getElementById('macwarn')||{}).textContent||''"), n: await evalJS("document.querySelectorAll('#macs select').length") });
  const evalJS = async e => (await S('Runtime.evaluate', { expression: e, returnByValue: true })).result.value;
  await until(() => evalJS("!!document.getElementById('export')"), 'the file input');
  await until(() => evalJS("document.getElementById('status').textContent.indexOf('Choose') === 0"), 'the page script to start');
  const el = await S('Runtime.evaluate', { expression: "document.getElementById('export')" });
  await S('DOM.setFileInputFiles', { files: [path.resolve(exportFile)], objectId: el.result.objectId });
  await until(() => evalJS("/mapped|\\.|error/i.test(document.getElementById('status').textContent) && document.getElementById('status').textContent.indexOf('Converting') < 0 && document.getElementById('status').textContent.indexOf('Choose') < 0"), 'the result');
  out.status = await evalJS("document.getElementById('status').textContent");
  out.yaml = (await evalJS("(document.querySelector('#result textarea')||{}).value||''")) || '';
  const textOf = id => evalJS("document.getElementById('" + id + "').innerText");
  if (mode === 'leave') {
    // R-WEB-38: choose an interface for every device the way the page's own match does (the select's value is set, no button is pressed), then leave step 2
    // with Next: the conversion must have been redone with the choices
    out.leave = { selects: await evalJS("document.querySelectorAll('#macs select[data-dev][data-node=\"a\"]').length"), pre: out.yaml };
    await evalJS("document.querySelectorAll('#macs select[data-dev]').forEach(function(s,i){ s.selectedIndex = (i % Math.max(1, s.options.length-1)) + 1 < s.options.length ? (i % Math.max(1, s.options.length-1)) + 1 : 0; s.dispatchEvent(new Event('change',{bubbles:true})); })");
    out.leave.unset = await evalJS("Array.from(document.querySelectorAll('#macs select[data-dev][data-node=\"a\"]')).filter(function(s){return !s.value;}).map(function(s){return s.getAttribute('data-dev');})");
    await evalJS("document.querySelector('#pane2 button[data-go=\"3\"], .step[data-pane=\"2\"] button[data-go=\"3\"]').click()");
    if (out.leave.selects > 0 && out.leave.unset.length < out.leave.selects) {
      await until(async () => (await evalJS("(document.querySelector('#result textarea')||{}).value||''")) !== out.yaml, 'the conversion on leaving the step');
    }
    out.leave.yaml = (await evalJS("(document.querySelector('#result textarea')||{}).value||''")) || '';
    out.leave.review = await evalJS("document.getElementById('result').innerText");
    out.leave.visible = await evalJS("Array.from(document.querySelectorAll('.step')).filter(function(p){return !p.hidden;}).map(function(p){return p.getAttribute('data-pane');})");
    out.panes = { brief: await textOf('ifbrief'), addrs: await textOf('addrs'), svcs: await textOf('svcs') };
    process.stdout.write(JSON.stringify(out));
    proc.kill('SIGKILL'); try { fs.rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }); } catch (e) { console.error('profile cleanup: ' + e.code); } // a killed Chromium may still be writing its profile (run 737: ENOTEMPTY); cleanup never fails the test
    process.exit(0);
  }
  // R-WEB-30: the page offers this machine's interfaces for the MAC placeholders; choose one for every device and convert again
  out.selects = await evalJS("document.querySelectorAll('#macs select[data-dev]').length");
  out.options = await evalJS("Array.from((document.querySelector('#macs select[data-dev]')||{options:[]}).options).map(function(o){return o.textContent;})");
  if (out.selects > 0) {
    await evalJS("document.querySelectorAll('#macs select[data-dev][data-node=\"a\"]').forEach(function(s,i){ s.selectedIndex = (i+1 < s.options.length) ? i+1 : 0; s.dispatchEvent(new Event('change',{bubbles:true})); })");
    await evalJS("document.querySelectorAll('#macs select[data-dev][data-node=\"b\"]').forEach(function(s,i){ s.selectedIndex = (i+1 < s.options.length) ? i+1 : 0; s.dispatchEvent(new Event('change',{bubbles:true})); })");
    out.peerSelects = await evalJS("document.querySelectorAll('#macs select[data-dev][data-node=\"b\"]').length");
    out.warn = await evalJS("(document.getElementById('macwarn')||{}).textContent||''");
    out.goDisabled = await evalJS("document.getElementById('macgo') ? document.getElementById('macgo').disabled : null");
    out.go = await evalJS("document.getElementById('macgo') ? !document.getElementById('macgo').disabled : null");
    if (!out.goDisabled) {
      await evalJS("document.getElementById('macgo').click()");
      await until(async () => (await evalJS("(document.querySelector('#result textarea')||{}).value||''")) !== out.yaml, 'the second conversion');
    }
    out.yaml2 = (await evalJS("(document.querySelector('#result textarea')||{}).value||''")) || '';
    out.all = await evalJS("Array.from(document.querySelectorAll('#result textarea')).map(function(t){return t.value;}).join('\\n=====\\n')");
    out.remaining = Array.from(new Set((out.all.match(/FILL-IN-MAC-OF-[A-Za-z0-9_.-]+/g) || [])));
    out.errs = await evalJS("Array.from(document.querySelectorAll('#result p.bad')).map(function(p){return p.textContent;})");
    out.steps = await evalJS("Array.from(document.querySelectorAll('#steps button')).map(function(b){return b.textContent.trim()+(b.disabled?' (locked)':'')+(b.className?' ['+b.className+']':'');})");
  }
  out.panes = await evalJS("({brief: document.getElementById('ifbrief').innerText, addrs: document.getElementById('addrs').innerText, svcs: document.getElementById('svcs').innerText, steps: Array.from(document.querySelectorAll('#steps button')).map(function(b){return b.disabled;}), visible: Array.from(document.querySelectorAll('.step')).filter(function(p){return !p.hidden;}).map(function(p){return p.getAttribute('data-pane');})})");
  // R-WEB-32: the click on "Review and edit in webbs" posts the converted file to /edit/load and lands on the editor with it
  const before = events.length;
  if (await evalJS("!!document.getElementById('edit-go')")) {
    await evalJS("document.getElementById('edit-go').click()");
    await until(async () => (await evalJS("location.pathname")) === '/edit' && (await evalJS("!!document.querySelector('textarea[name=yaml]')")), 'the editor page');
    out.edit = { path: await evalJS("location.pathname"), yaml: (await evalJS("document.querySelector('textarea[name=yaml]').value")) || '' };
    // R-WEB-36: the editor has a block per section; change the host name in its field and Check, then break the WAN address and Check again
    const nav = async (clickExpr, what) => {
      await evalJS("window.__gone = 1");
      await evalJS(clickExpr);
      await until(async () => (await evalJS("window.__gone")) === undefined && (await evalJS("document.readyState")) === 'complete', what);
    };
    out.editor = { sections: await evalJS("Array.from(document.querySelectorAll('#sections-m details.sec')).map(function(d){return d.getAttribute('data-sec');})"),
      fields: await evalJS("document.querySelectorAll('#sections-m input[type=text], #sections-m textarea[name^=\"f.\"]').length"),
      tables: await evalJS("document.querySelectorAll('#sections-m .tbl').length"),
      raws: await evalJS("document.querySelectorAll('#sections-m textarea[name^=\"raw.\"]').length") };
    if (await evalJS("!!document.querySelector('input[name=\"f.m.hostname\"]')")) {
      await evalJS("document.querySelector('input[name=\"f.m.hostname\"]').value = 'edited-in-field'");
      await nav("document.getElementById('edit-check').click()", 'the check');
      out.editor.hostnameAfter = await evalJS("(document.querySelector('textarea[name=yaml]')||{}).value.split('\\n').filter(function(l){return l.indexOf('hostname:')===0;})[0]||''");
      out.editor.hostnameField = await evalJS("(document.querySelector('input[name=\"f.m.hostname\"]')||{}).value");
    }
    if (await evalJS("!!document.querySelector('input[name=\"f.m.wan/address\"]')")) {
      await evalJS("document.querySelector('input[name=\"f.m.wan/address\"]').value = 'not-an-address'");
      await nav("document.getElementById('edit-check').click()", 'the second check');
      out.editor.wanMsgs = await evalJS("Array.from(document.querySelectorAll('#sections-m details[data-sec=wan] ul.secmsg li')).map(function(l){return l.textContent;})");
      out.editor.wanBad = await evalJS("document.querySelector('#sections-m details[data-sec=wan]').className");
      out.editor.wanKept = await evalJS("document.querySelector('input[name=\"f.m.wan/address\"]').value");
    }
    out.editRequests = events.slice(before).filter(e => e.method === 'Network.requestWillBeSent').map(e => ({ method: e.params.request.method, url: e.params.request.url }));
  }
  for (const e of events.slice(0, before)) {
    if (e.method === 'Network.requestWillBeSent') out.requests.push({ method: e.params.request.method, url: e.params.request.url, body: !!e.params.request.hasPostData });
    if (e.method === 'Runtime.exceptionThrown') out.errors.push(JSON.stringify(e.params.exceptionDetails.exception || e.params.exceptionDetails.text).slice(0, 300));
    if (e.method === 'Log.entryAdded' && e.params.entry.level === 'error') out.errors.push(e.params.entry.text + ' ' + (e.params.entry.url || ''));
  }
} catch (err) {
  out.fatal = String(err);
  try { out.fatalState = await evalJSsafe(); } catch (e) {}
  out.events = events.filter(e => /exception|Log\.entry|consoleAPI|loadingFailed|securityState/i.test(e.method)).slice(0, 12).map(e => JSON.stringify(e.params).slice(0, 400));
}
process.stdout.write(JSON.stringify(out));
proc.kill('SIGKILL'); try { fs.rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }); } catch (e) { console.error('profile cleanup: ' + e.code); } // a killed Chromium may still be writing its profile (run 737: ENOTEMPTY); cleanup never fails the test
process.exit(0);
