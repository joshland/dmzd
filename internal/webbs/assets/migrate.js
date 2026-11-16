// SPDX-License-Identifier: GPL-2.0-only
// The OPNsense import page (R-WEB-16). The export is read in this browser and converted here by the migrator compiled to WebAssembly
// (cmd/dmzd-migrate-wasm). Nothing is sent anywhere: the only network request this script makes is the GET of /assets/migrate.wasm.
(function () {
  'use strict';
  var out = document.getElementById('result');
  var status = document.getElementById('status');
  var picker = document.getElementById('export');
  var macBox = document.getElementById('macs');
  var text = null;        // the export, held in memory only
  var ready = null;       // a promise for the loaded module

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

  function macs() {
    var m = {};
    macBox.querySelectorAll('input[data-dev]').forEach(function (i) {
      var v = i.value.trim();
      if (v) { m[i.getAttribute('data-dev')] = v; }
    });
    return m;
  }

  function show(r) {
    out.textContent = '';
    if (r.error) { say(r.error, true); return; }
    say(r.mapped + ' mapped, ' + r.review + ' to review, ' + r.unmapped + ' not migrated. Nothing left this computer.', false);
    var yaml = document.createElement('textarea');
    yaml.readOnly = true; yaml.rows = 18; yaml.value = r.yaml; yaml.setAttribute('aria-label', 'gateway.yml');
    var rep = document.createElement('pre');
    rep.textContent = r.report;
    var dl = document.createElement('a');
    dl.textContent = 'Download gateway.yml';
    dl.download = 'gateway.yml';
    dl.href = URL.createObjectURL(new Blob([r.yaml], { type: 'text/yaml' }));
    out.appendChild(dl); out.appendChild(yaml);
    if (r.errors.length) {
      var e = document.createElement('p'); e.className = 'bad';
      e.textContent = 'gateway.yml does not validate yet (' + r.errors.length + ' errors); first: ' + r.errors[0];
      out.appendChild(e);
    }
    out.appendChild(rep);
    // one field per MAC placeholder, so the admin can fill them in and convert again
    var seen = {}, re = /FILL-IN-MAC-OF-([A-Za-z0-9_.-]+)/g, mm;
    while ((mm = re.exec(r.yaml)) !== null) { seen[mm[1]] = true; }
    var devs = Object.keys(seen);
    if (devs.length && !macBox.querySelector('input')) {
      devs.forEach(function (d) {
        var l = document.createElement('label'); l.textContent = 'MAC of ' + d + ' ';
        var i = document.createElement('input'); i.setAttribute('data-dev', d); i.placeholder = 'aa:bb:cc:dd:ee:ff'; i.size = 18;
        l.appendChild(i); macBox.appendChild(l);
      });
      var b = document.createElement('button'); b.type = 'button'; b.textContent = 'Convert again';
      b.addEventListener('click', convert); macBox.appendChild(b);
    }
  }

  async function convert() {
    if (text === null) { return; }
    try {
      say('Converting in this browser...', false);
      await load();
      show(globalThis.dmzMigrate(text, macs(), ''));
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
