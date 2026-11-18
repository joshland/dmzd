// SPDX-License-Identifier: GPL-2.0-only
// The OPNsense import page (R-WEB-16). The export is read in this browser and converted here by the migrator compiled to WebAssembly
// (cmd/dmzd-migrate-wasm). Nothing is sent anywhere: the requests this script makes are GETs of this server's own files (/assets/migrate.wasm) and of the
// interfaces of this machine and its pair (/import/nics, R-WEB-30); no request carries the export or anything from it.
(function () {
  'use strict';
  var M = globalThis.DmzMacs;
  var out = document.getElementById('result');
  var status = document.getElementById('status');
  var picker = document.getElementById('export');
  var macBox = document.getElementById('macs');
  var text = null;        // the export, held in memory only
  var ready = null;       // a promise for the loaded module
  var nics = null;        // the answer of /import/nics: {self: {name, nics}, peer: null | {name, nics}}, or null when it could not be had
  var nicsReq = null;

  function say(msg, bad) { status.textContent = msg; status.className = bad ? 'bad' : 'mut'; }

  function load() {
    if (ready) { return ready; }
    ready = (async function () {
      var go = new Go();
      var res = await WebAssembly.instantiateStreaming(fetch('/assets/migrate.wasm'), go.importObject);
      go.run(res.instance);
    })();
    return ready;
  }

  // the interfaces of this machine and of the paired one: what the export does not have (R-WEB-30); without them the page still works with typed MACs
  function loadNICs() {
    if (!nicsReq) {
      nicsReq = fetch('/import/nics', { credentials: 'same-origin' }).then(function (r) { return r.ok ? r.json() : null; })
        .catch(function () { return null; }).then(function (j) { nics = j; return j; });
    }
    return nicsReq;
  }

  function hasPeer() { return !!(nics && nics.peer); }

  // collect gives {device: MAC} for node 'a' (this machine) or 'b' (the peer): a typed MAC wins over the chosen interface; empty ones are left out
  function collect(node) {
    var m = {};
    macBox.querySelectorAll('select[data-dev][data-node="' + node + '"]').forEach(function (s) {
      if (s.value) { m[s.getAttribute('data-dev')] = s.value; }
    });
    macBox.querySelectorAll('input[data-dev][data-node="' + node + '"]').forEach(function (i) {
      var v = i.value.trim();
      if (v) { m[i.getAttribute('data-dev')] = v; }
    });
    return m;
  }

  function el(tag, text, cls) {
    var e = document.createElement(tag);
    if (text) { e.textContent = text; }
    if (cls) { e.className = cls; }
    return e;
  }

  function nicTable(title, host) {
    var box = el('div');
    box.appendChild(el('p', title));
    var t = el('table');
    var head = el('tr');
    ['Interface', 'MAC', 'Link', 'IPv4'].forEach(function (h) { head.appendChild(el('th', h)); });
    t.appendChild(head);
    host.nics.forEach(function (n) {
      var r = el('tr');
      [n.name, n.mac, n.carrier ? 'up' : 'no link', (n.ipv4 || []).join(', ')].forEach(function (c) { r.appendChild(el('td', c)); });
      t.appendChild(r);
    });
    box.appendChild(t);
    return box;
  }

  function choice(dev, node, host) {
    var s = el('select');
    s.setAttribute('data-dev', dev); s.setAttribute('data-node', node);
    s.setAttribute('aria-label', 'Interface of ' + host.name + ' for ' + dev);
    var none = el('option', '- choose an interface of ' + host.name + ' -'); none.value = '';
    s.appendChild(none);
    host.nics.forEach(function (n) { var o = el('option', M.describe(n)); o.value = n.mac; s.appendChild(o); });
    return s;
  }

  function typed(dev, node) {
    var i = el('input');
    i.setAttribute('data-dev', dev); i.setAttribute('data-node', node); i.type = 'text';
    i.placeholder = 'or type a MAC'; i.size = 18;
    i.setAttribute('aria-label', 'Typed MAC of ' + dev + (node === 'b' ? ' on the peer' : ''));
    return i;
  }

  function checkMACs() {
    var warn = document.getElementById('macwarn');
    var msgs = M.problems(collect('a')).concat(hasPeer() ? M.problems(collect('b')).map(function (m) { return m + ' (peer)'; }) : []);
    if (warn) { warn.textContent = msgs.join(' '); }
    var btn = document.getElementById('macgo');
    if (btn) { btn.disabled = msgs.length > 0; }
  }

  // one row per MAC placeholder, with the interfaces of this machine (and the peer's) to choose from, so that the admin does not have to read MACs off a label
  function buildMACs(devs) {
    var pair = hasPeer();
    macBox.appendChild(el('h3', 'Which interface is which?'));
    macBox.appendChild(el('p', 'An OPNsense backup has no MAC addresses. Choose, for each of its devices, the interface of this firewall' + (pair ? ' and of its pair' : '') + ' that takes its place; the MAC is filled in for you.', 'mut'));
    if (nics) {
      macBox.appendChild(nicTable('Interfaces of this firewall (' + nics.self.name + '):', nics.self));
      if (pair) { macBox.appendChild(nicTable('Interfaces of its pair (' + nics.peer.name + '):', nics.peer)); }
    }
    devs.forEach(function (d) {
      var row = el('p');
      row.appendChild(el('span', d + '  '));
      if (nics) { row.appendChild(choice(d, 'a', nics.self)); }
      row.appendChild(typed(d, 'a'));
      if (pair) {
        row.appendChild(el('span', '  pair: '));
        row.appendChild(choice(d, 'b', nics.peer));
        row.appendChild(typed(d, 'b'));
      }
      macBox.appendChild(row);
    });
    var warn = el('p', '', 'bad'); warn.id = 'macwarn'; macBox.appendChild(warn);
    if (nics) {
      var sug = el('button', 'Suggest by order'); sug.type = 'button';
      sug.title = 'a starting point: the devices in the order of the export get the interfaces in the order of their names. Check it.';
      sug.addEventListener('click', function () {
        [['a', nics.self], ['b', nics.peer]].forEach(function (p) {
          if (!p[1]) { return; }
          var s = M.suggest(devs, p[1].nics);
          macBox.querySelectorAll('select[data-dev][data-node="' + p[0] + '"]').forEach(function (sel) { sel.value = s[sel.getAttribute('data-dev')] || ''; });
        });
        checkMACs();
      });
      macBox.appendChild(sug);
    }
    var go = el('button', 'Convert again'); go.type = 'button'; go.id = 'macgo';
    go.addEventListener('click', convert); macBox.appendChild(go);
    macBox.addEventListener('input', checkMACs); macBox.addEventListener('change', checkMACs);
  }

  function result(heading, file, r) {
    var box = el('div');
    box.appendChild(el('h3', heading));
    var yaml = el('textarea'); yaml.readOnly = true; yaml.rows = 18; yaml.value = r.yaml; yaml.setAttribute('aria-label', heading);
    var dl = el('a', 'Download ' + file); dl.download = file;
    dl.href = URL.createObjectURL(new Blob([r.yaml], { type: 'text/yaml' }));
    box.appendChild(dl); box.appendChild(yaml);
    if (r.errors.length) {
      box.appendChild(el('p', file + ' does not validate yet (' + r.errors.length + ' errors); first: ' + r.errors[0], 'bad'));
    }
    return box;
  }

  // R-WEB-32: on the admin's click, the converted gateway.yml (it holds no passwords: the migrator copies none) goes to this dmzd-webbs, to be reviewed and edited
  // as a whole and saved there; the backup itself stays in this browser. The one post this page makes, and only on this click.
  function handoff(results) {
    var b = el('button', 'Review and edit in webbs'); b.type = 'button'; b.id = 'edit-go';
    b.title = 'Sends the converted gateway.yml to this dmzd-webbs, where the whole file can be reviewed, edited and saved. The backup stays in this browser.';
    b.addEventListener('click', function () {
      var f = document.createElement('form'); f.method = 'post'; f.action = '/edit/load';
      function field(name, value) { var t = document.createElement('textarea'); t.name = name; t.value = value; t.hidden = true; f.appendChild(t); }
      field('yaml', results[0].r.yaml);
      if (results[1] && results[1].r.yaml) { field('yaml_peer', results[1].r.yaml); }
      field('report', results[0].r.report || '');
      document.body.appendChild(f); f.submit();
    });
    return b;
  }

  function show(results) {
    out.textContent = '';
    var first = results[0].r;
    if (first.error) { say(first.error, true); return; }
    say(first.mapped + ' mapped, ' + first.review + ' to review, ' + first.unmapped + ' not migrated. Nothing left this computer.', false);
    results.forEach(function (x) { if (x.r.error) { out.appendChild(el('p', x.heading + ': ' + x.r.error, 'bad')); } else { out.appendChild(result(x.heading, x.file, x.r)); } });
    if (!first.errors.length || results[0].r.yaml) { out.appendChild(handoff(results)); }
    var rep = el('pre', first.report);
    out.appendChild(rep);
    // one choice per MAC placeholder, so the admin can fill them in and convert again
    var seen = {}, order = [], re = /FILL-IN-MAC-OF-([A-Za-z0-9_.-]+)/g, mm;
    results.forEach(function (x) {
      if (!x.r.yaml) { return; }
      re.lastIndex = 0;
      while ((mm = re.exec(x.r.yaml)) !== null) { if (!seen[mm[1]]) { seen[mm[1]] = true; order.push(mm[1]); } }
    });
    if (order.length && !macBox.querySelector('select, input')) { buildMACs(order); checkMACs(); }
  }

  async function convert() {
    if (text === null) { return; }
    try {
      say('Converting in this browser...', false);
      await load();
      await loadNICs();
      var pair = hasPeer();
      var results = [{ heading: pair ? 'gateway.yml for this firewall (' + nics.self.name + ')' : 'gateway.yml', file: 'gateway.yml',
                       r: globalThis.dmzMigrate(text, collect('a'), pair ? 'a' : '') }];
      if (pair && Object.keys(collect('b')).length) {
        results.push({ heading: 'gateway.yml for its pair (' + nics.peer.name + ')', file: 'gateway-' + nics.peer.name + '.yml',
                       r: globalThis.dmzMigrate(text, collect('b'), 'b') });
      }
      show(results);
    } catch (err) { say('The converter did not start: ' + err, true); }
  }

  picker.addEventListener('change', function () {
    var f = picker.files && picker.files[0];
    if (!f) { return; }
    if (f.size > 64 * 1024 * 1024) { say('That file is too large for an OPNsense export.', true); return; }
    f.text().then(function (t) { text = t; macBox.textContent = ''; convert(); });
  });
  say('Choose the config.xml you exported from OPNsense. It is read here and never uploaded.', false);
}());
