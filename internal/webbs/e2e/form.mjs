// SPDX-License-Identifier: GPL-2.0-only
// Drives headless Chromium over the DevTools protocol for the form page test (R-WEB-17, R-WEB-24):
//   node form.mjs CHROMIUM URL COOKIE_NAME COOKIE_VALUE
// Opens URL/, exercises the page script (assets/form.js) and prints JSON of what happened: the fixed text beside a network field follows the field, the draft beside the form is
// refreshed by a post to /draft, zones are added and removed, and (on a paired page) the peer's column is there; plus the requests and the console errors. Needs node 22+.
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const [, , chromium, base, cookieName, cookieValue] = process.argv;
const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'webbs-form-'));
const proc = spawn(chromium, [...(process.getuid && process.getuid() === 0 ? ['--no-sandbox'] : []), '--headless=new', '--disable-gpu', '--ignore-certificate-errors', '--remote-debugging-port=0', '--user-data-dir=' + profile, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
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
const send = (method, params = {}, sessionId) => new Promise((res, rej) => { const i = ++id; pending.set(i, [res, rej]); ws.send(JSON.stringify({ id: i, method, params, sessionId })); });

// what runs in the page: everything the script is supposed to do, with its answers
const steps = `(async () => {
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const r = {};
  const f = document.getElementById('f'), draft = document.getElementById('draft');
  r.js = document.documentElement.classList.contains('js');
  r.paired = !!f.elements['p_hostname'];
  const pres = Array.from(f.querySelectorAll('[data-pre-of]'));
  r.preCount = pres.length;
  const lan = f.elements['lan_base'];
  const lanPre = f.querySelector('[data-pre-of="lan_base"]');
  r.pre0 = lanPre ? lanPre.textContent : null;
  const before = draft.innerHTML;
  lan.value = '172.16.5.0/24';
  lan.dispatchEvent(new Event('input', { bubbles: true }));
  await sleep(100);
  r.pre1 = lanPre ? lanPre.textContent : null;
  await sleep(2500);
  r.draftChanged = draft.innerHTML !== before;
  r.draftHasNew = draft.innerText.indexOf('172.16.5') >= 0;
  r.draftText = draft.innerText.slice(0, 300);
  lan.value = 'garbage';
  lan.dispatchEvent(new Event('input', { bubbles: true }));
  await sleep(100);
  r.preGarbage = lanPre ? lanPre.textContent : null;
  lan.value = '172.16.5.0/24';
  lan.dispatchEvent(new Event('input', { bubbles: true }));
  const z1 = f.querySelectorAll('[data-zone="1"]');
  r.zoneHidden0 = z1.length > 0 && z1[0].classList.contains('off');
  document.getElementById('addzone').click();
  r.zoneHidden1 = z1[0].classList.contains('off');
  const name1 = f.elements['zone1_name'];
  r.zoneFocus = document.activeElement === name1;
  name1.value = 'guest';
  const rm = f.querySelector('[data-rmzone="1"]');
  rm.click();
  r.zoneHidden2 = z1[0].classList.contains('off');
  r.zoneNameCleared = name1.value === '';
  await sleep(1500);
  r.noDraftError = !/error|exception/i.test(draft.innerText.slice(0, 200));
  return r;
})()`;

const out = { result: null, requests: [], errors: [] };
try {
  const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
  const S = (m, p) => send(m, p, sessionId);
  await S('Network.enable'); await S('Page.enable'); await S('Runtime.enable'); await S('Log.enable');
  const u = new URL(base);
  await S('Network.setCookie', { name: cookieName, value: cookieValue, domain: u.hostname, path: '/', httpOnly: true });
  await S('Page.navigate', { url: base + '/' });
  const until = async (fn, what, ms = 20000) => { const t0 = Date.now(); for (;;) { const v = await fn(); if (v) return v; if (Date.now() - t0 > ms) throw new Error('timeout: ' + what); await new Promise(r => setTimeout(r, 100)); } };
  const evalJS = async (e, p = false) => (await S('Runtime.evaluate', { expression: e, returnByValue: true, awaitPromise: p })).result.value;
  await until(() => evalJS("!!document.getElementById('f') && document.documentElement.classList.contains('js')"), 'the form and its script');
  out.result = await evalJS(steps, true);
  for (const e of events) {
    if (e.method === 'Network.requestWillBeSent') out.requests.push({ method: e.params.request.method, url: e.params.request.url, body: !!e.params.request.hasPostData });
    if (e.method === 'Runtime.exceptionThrown') out.errors.push(JSON.stringify(e.params.exceptionDetails.exception || e.params.exceptionDetails.text).slice(0, 300));
    if (e.method === 'Log.entryAdded' && e.params.entry.level === 'error') out.errors.push(e.params.entry.text + ' ' + (e.params.entry.url || ''));
  }
} catch (err) {
  out.fatal = String(err);
}
process.stdout.write(JSON.stringify(out));
proc.kill('SIGKILL'); try { fs.rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }); } catch (e) { console.error('profile cleanup: ' + e.code); } // a killed Chromium may still be writing its profile (run 737: ENOTEMPTY); cleanup never fails the test
process.exit(0);
