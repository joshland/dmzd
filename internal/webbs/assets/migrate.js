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
  var stepsNav = document.getElementById('steps');
  var loaded = false;     // a file has been converted: the steps after the first can be reached
  var cur = 1;
  var ov = null;          // the overview of the export, from the migrator (R-WEB-35)
  var text = null;        // the export, held in memory only
  var ready = null;       // a promise for the loaded module
  var nics = null;        // the answer of /import/nics: {self: {name, nics}, peer: null | {name, nics}}, or null when it could not be had
  var nicsReq = null;
  var lastSig = null;     // the interface choices the shown conversion was made with (R-WEB-38)
  var nicsWhy = '';       // why the interfaces could not be had, shown instead of silently asking for typed MACs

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
      nicsReq = fetch('/import/nics', { credentials: 'same-origin' }).then(function (r) { if (!r.ok) { nicsWhy = 'the server answered ' + r.status; return null; } return r.json(); })
        .catch(function (e) { nicsWhy = String(e); return null; }).then(function (j) { nics = j; return j; });
    }
    return nicsReq;
  }

  function hasPeer() { return !!(nics && nics.peer); }

  // collect gives {device: MAC} for node 'a' (this machine) or 'b' (the peer): a typed MAC wins over the chosen interface; empty ones are left out
  function collect(node) {
    var m = {};
    macBox.querySelectorAll('select[data-dev][data-node="' + node + '"]').forEach(function (s) {
      if (s.value && s.getAttribute('data-dev') !== 'ha_link') { m[s.getAttribute('data-dev')] = s.value; }
    });
    macBox.querySelectorAll('input[data-dev][data-node="' + node + '"]').forEach(function (i) {
      var v = i.value.trim();
      if (v && i.getAttribute('data-dev') !== 'ha_link') { m[i.getAttribute('data-dev')] = v; }
    });
    return m;
  }

  // collectHA is the answers of the "High availability" box for node 'a' or 'b' (R-MIG-14): null when the box is off. A typed MAC wins over the chosen interface.
  function collectHA(node) {
    var on = document.getElementById('ha-on');
    if (!on || !on.checked) { return null; }
    var v = function (id) { var e = document.getElementById(id); return e ? e.value.trim() : ''; };
    var h = { role: v('ha-role'), wan_vip: v('ha-wan'), lan_vip: v('ha-lan'), zone_vips: {} };
    macBox.querySelectorAll('input[data-ha-zone]').forEach(function (i) { var z = i.value.trim(); if (z) { h.zone_vips[i.getAttribute('data-ha-zone')] = z; } });
    if (document.getElementById('ha-kind-vlan').checked) {
      var id = parseInt(v('ha-vlan'), 10);
      if (id >= 1 && id <= 4094) { h.link_vlan = id; }
    } else {
      var mac = '';
      macBox.querySelectorAll('select[data-dev="ha_link"][data-node="' + node + '"]').forEach(function (s) { if (s.value) { mac = s.value; } });
      macBox.querySelectorAll('input[data-dev="ha_link"][data-node="' + node + '"]').forEach(function (i) { if (i.value.trim()) { mac = i.value.trim(); } });
      if (mac) { h.link_mac = mac; }
    }
    return h;
  }

  // buildHA is the "High availability" box of step 2: what the export cannot say about a pair, and a material change from a single OPNsense box (Q-WEB-5, R-MIG-14).
  function buildHA() {
    var pair = hasPeer();
    var box = el('fieldset', '', 'ha'); box.appendChild(el('legend', 'High availability (a pair of dmzd nodes)'));
    box.appendChild(el('p', 'Tick this when these machines are a pair. The export has no say in it (a single OPNsense box, or CARP addresses that this page cannot place), so you choose the shared addresses and the link between the nodes. It is written as the `ha` section of the file.', 'mut'));
    var on = el('input'); on.type = 'checkbox'; on.id = 'ha-on';
    var l0 = el('label'); l0.appendChild(on); l0.appendChild(document.createTextNode(' this is an HA pair')); box.appendChild(el('p')).appendChild(l0);
    var f = el('div'); f.id = 'ha-fields'; f.hidden = true; box.appendChild(f);
    function field(label, id, ph, size) { var p = el('p'); p.appendChild(document.createTextNode(label + ' ')); var i = el('input'); i.type = 'text'; i.id = id; i.placeholder = ph; i.size = size || 20; p.appendChild(i); f.appendChild(p); return i; }
    if (!pair) {
      var rp = el('p'); rp.appendChild(document.createTextNode('This node is the '));
      var rs = el('select'); rs.id = 'ha-role';
      ['primary', 'secondary'].forEach(function (r) { var o = el('option', r); o.value = r; rs.appendChild(o); });
      rp.appendChild(rs); f.appendChild(rp);
    } else { var hr = el('input'); hr.type = 'hidden'; hr.id = 'ha-role'; f.appendChild(hr); f.appendChild(el('p', 'This machine is the primary; its pair is the secondary.', 'mut')); }
    field('Shared WAN address (both nodes answer on it):', 'ha-wan', 'e.g. 203.0.113.3/29');
    field('Shared LAN address:', 'ha-lan', 'e.g. 10.76.2.1/24');
    var lans = (ov && ov.Interfaces ? ov.Interfaces : []).filter(function (i) { return i.Role === 'lan' && i.Zone; });
    lans.slice(1).forEach(function (z) {
      var p = el('p'); p.appendChild(document.createTextNode('Shared address of zone ' + z.Zone + ' (' + z.Dev + '): '));
      var i = el('input'); i.type = 'text'; i.size = 20; i.placeholder = 'e.g. 10.11.1.1/24'; i.setAttribute('data-ha-zone', z.Zone); i.setAttribute('aria-label', 'Shared address of zone ' + z.Zone);
      p.appendChild(i); f.appendChild(p);
    });
    var kp = el('div'); kp.appendChild(el('p', 'The link between the two nodes (the heartbeat and the sync):'));
    var rd = el('input'); rd.type = 'radio'; rd.name = 'ha-kind'; rd.id = 'ha-kind-ded'; rd.checked = true;
    var rv = el('input'); rv.type = 'radio'; rv.name = 'ha-kind'; rv.id = 'ha-kind-vlan';
    var ld = el('label'); ld.appendChild(rd); ld.appendChild(document.createTextNode(' a dedicated NIC (recommended)'));
    var lv = el('label'); lv.appendChild(rv); lv.appendChild(document.createTextNode(' a VLAN on the LAN NIC (no third NIC: the heartbeat shares the NIC with LAN traffic, and the switch must carry the VLAN)'));
    kp.appendChild(el('p')).appendChild(ld); kp.appendChild(el('p')).appendChild(lv); f.appendChild(kp);
    var ded = el('div'); ded.id = 'ha-ded';
    if (nics && !nics.workstation) { var s = choice('ha_link', 'a', nics.self); ded.appendChild(s); }
    ded.appendChild(typed('ha_link', 'a'));
    if (pair) { ded.appendChild(el('span', '  pair: ')); if (nics) { ded.appendChild(choice('ha_link', 'b', nics.peer)); } ded.appendChild(typed('ha_link', 'b')); }
    f.appendChild(ded);
    var vp = el('p'); vp.id = 'ha-vl'; vp.hidden = true; vp.appendChild(document.createTextNode('VLAN id: '));
    var vi = el('input'); vi.type = 'number'; vi.id = 'ha-vlan'; vi.min = 1; vi.max = 4094; vi.value = 99; vp.appendChild(vi); f.appendChild(vp);
    on.addEventListener('change', function () { f.hidden = !on.checked; });
    function kind() { ded.hidden = rv.checked; vp.hidden = !rv.checked; }
    rd.addEventListener('change', kind); rv.addEventListener('change', kind);
    macBox.appendChild(box);
  }

  // collectNames gives {device: name} the admin typed in step 2 (R-MIG-13, Q-MIG-4): the Linux name of that NIC on the new host; empty ones are left to the default
  function collectNames() {
    var m = {};
    macBox.querySelectorAll('input[data-name-dev]').forEach(function (i) {
      var v = i.value.trim();
      if (v) { m[i.getAttribute('data-name-dev')] = v; }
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
    var msgs = M.nameProblems(collectNames()).concat(M.problems(collect('a'))).concat(hasPeer() ? M.problems(collect('b')).map(function (m) { return m + ' (peer)'; }) : []);
    if (warn) { warn.textContent = msgs.join(' '); }
    var btn = document.getElementById('macgo');
    if (btn) { btn.disabled = msgs.length > 0; }
  }

  function td(row, content) {
    var c = el('td');
    if (content instanceof Node) { c.appendChild(content); } else { c.textContent = content == null ? '' : content; }
    row.appendChild(c);
    return c;
  }

  function table(cols, cls) {
    var t = el('table', '', cls || 'brief');
    var h = el('tr');
    cols.forEach(function (c) { h.appendChild(el('th', c)); });
    t.appendChild(h);
    return t;
  }

  function tag(text, cls) { return el('span', text, 'tag ' + (cls || '')); }

  // ---- steps (R-WEB-35): tabs across the top, Back/Next under each pane; a step that still needs the admin is marked
  function go(n) {
    if (n > 1 && !loaded) { return; }
    // R-WEB-38: the interface choices of step 2 are applied to the conversion when the admin leaves the step, as "Convert again" does
    if (cur === 2 && n !== 2 && loaded && lastSig !== null && sig() !== lastSig) { applyChoices(); }
    cur = n;
    document.querySelectorAll('.step').forEach(function (p) { p.hidden = String(p.getAttribute('data-pane')) !== String(n); });
    stepsNav.querySelectorAll('button').forEach(function (b) { b.classList.toggle('on', b.getAttribute('data-step') === String(n)); });
  }

  // the choices of step 2 as one string: what the shown conversion was made with, and what it would be made with now
  function sig() { return JSON.stringify([collect('a'), hasPeer() ? collect('b') : {}, collectNames(), collectHA('a'), hasPeer() ? collectHA('b') : null]); }

  function applyChoices() {
    var warn = document.getElementById('macwarn');
    if (warn && warn.textContent) { say('The interface choices have a problem (' + warn.textContent.trim() + '): they were not applied. Fix them in step 2.', true); return; }
    convert();
  }

  function mark(n, state) {
    var b = stepsNav.querySelector('button[data-step="' + n + '"]');
    if (b) { b.classList.remove('todo', 'done'); if (state) { b.classList.add(state); } }
  }

  stepsNav.addEventListener('click', function (e) { var b = e.target.closest('button[data-step]'); if (b && !b.disabled) { go(+b.getAttribute('data-step')); } });
  document.querySelectorAll('button[data-go]').forEach(function (b) { b.addEventListener('click', function () { go(+b.getAttribute('data-go')); }); });

  function unlock() {
    loaded = true;
    stepsNav.querySelectorAll('button').forEach(function (b) { b.disabled = false; });
  }

  // ---- step 2: the interface brief, and the choice of this machine's interface for every device that needs a MAC
  function ifaceUse(dev) {
    return ov.Interfaces.filter(function (i) { return i.Dev === dev || (i.VLAN && i.VLAN.slice(-(dev.length + 4)) === 'on ' + dev && i.VLAN.indexOf(' on ' + dev) >= 0 && i.VLAN.endsWith(' on ' + dev)); });
  }

  function tunnelFor(dev) { return (ov.Tunnels || []).filter(function (t) { return t.Dev === dev; })[0]; }

  function tunnelRole(dev) {
    var t = tunnelFor(dev);
    return t && t.Mapped ? 'HE tunnel: becomes wan.ipv6' : 'tunnel: not migrated';
  }

  // R-WEB-37: the gif tunnels of the export, their endpoints and gateway, what is mapped and what is left to the admin
  function tunnelTable() {
    var box = el('div');
    box.appendChild(el('h3', 'IPv6 tunnel'));
    var t = table(['Interface', 'Server IPv4', 'Client IPv6', 'Server IPv6', 'Gateway', 'Broker account', 'Becomes']);
    ov.Tunnels.forEach(function (x) {
      var r = el('tr');
      td(r, (x.Key || '—') + ' (' + x.Dev + ')' + (x.Descr ? ' ' + x.Descr : ''));
      td(r, x.ServerV4 ? el('code', x.ServerV4) : '—'); td(r, x.ClientV6 ? el('code', x.ClientV6) : '—'); td(r, x.ServerV6 ? el('code', x.ServerV6) : '—');
      td(r, x.Gateway || '—');
      td(r, x.TunnelID ? 'tunnel ' + x.TunnelID + ', login ' + x.Username + '; the password is not read' : '—');
      td(r, x.Mapped ? 'wan.ipv6 (6in4 tunnel). Left to you: the update password in /etc/dmz/he/update.secret (not copied), and the routed prefix at tunnelbroker.net' : x.Why);
      t.appendChild(r);
    });
    box.appendChild(t);
    return box;
  }

  function briefTable() {
    var t = table(['Name', 'Description', 'Device', 'Role', 'IPv4', 'IPv6', 'VLAN', 'Gateway']);
    ov.Interfaces.forEach(function (i) {
      var r = el('tr', '', i.Role === 'other' ? 'other' : '');
      td(r, i.Key); td(r, i.Descr || '—'); td(r, el('code', i.Dev));
      td(r, tag(i.Role === 'wan' ? 'WAN' : i.Role === 'lan' ? 'LAN zone' : i.Role === 'tunnel' ? tunnelRole(i.Dev) : 'not a zone', i.Role));
      td(r, i.V4 === 'dhcp' ? tag('DHCP', '') : (i.V4 ? el('code', i.V4) : '—'));
      td(r, i.V6 ? el('code', i.V6) : '—'); td(r, i.VLAN || '—'); td(r, i.Gateway || '—');
      t.appendChild(r);
    });
    return t;
  }

  function buildBrief(devs) {
    var box = document.getElementById('ifbrief');
    box.textContent = '';
    var pair = hasPeer();
    var hint = el('div', '', 'hint');
    hint.appendChild(el('p', 'What the export has: ' + ov.Interfaces.length + ' interface(s). Static addresses are shown as written; they become the addresses of the zones in the new file. ' +
      'An export holds no MAC addresses, so below each device is matched to a network interface of this firewall' + (pair ? ' and of its pair' : '') + '.'));
    box.appendChild(hint);
    box.appendChild(briefTable());
    if (ov.Tunnels.length) { box.appendChild(tunnelTable()); }
    box.appendChild(el('h3', devs.length ? 'Which interface of this firewall takes its place?' : 'Interfaces matched'));
  }

  function mapRows(devs) {
    var pair = hasPeer();
    if (nics && nics.workstation) {
      macBox.appendChild(el('p', 'This page runs on a workstation, not on the firewall, so it cannot list the firewall\'s interfaces. Type the MAC of each interface (ip -br link on the firewall shows them).', 'mut'));
    } else if (nics) {
      macBox.appendChild(nicTable('Interfaces of this firewall (' + nics.self.name + '):', nics.self));
      if (pair) { macBox.appendChild(nicTable('Interfaces of its pair (' + nics.peer.name + '):', nics.peer)); }
    } else {
      macBox.appendChild(el('p', 'This page could not read the interfaces of this machine (' + (nicsWhy || 'no answer') + '), so the MACs have to be typed (ip -br link shows them). Reload the page; if it persists, the login may have expired.', 'bad'));
    }
    devs.forEach(function (d) {
      var uses = ifaceUse(d);
      var label = el('div');
      label.appendChild(el('b', d));
      var what = uses.map(function (i) { return i.Key + (i.V4 && i.V4 !== 'dhcp' ? ' ' + i.V4 : ''); }).join(', ');
      if (what) { label.appendChild(el('div', 'carries ' + what, 'mut')); }
      if (/^ha\d*$/.test(d)) { label.appendChild(el('div', 'the cable between the two firewalls; leave it empty if this machine has no spare interface for it yet', 'mut')); }
      var row = el('div', '', 'map');
      row.appendChild(label);
      var pick = el('div');
      var note = '';
      if (nics && !nics.workstation) { var s = choice(d, 'a', nics.self); pick.appendChild(s); note = prefill(s, uses, nics.self); }
      pick.appendChild(typed(d, 'a'));
      if (pair) {
        pick.appendChild(el('span', '  pair: '));
        var sb = choice(d, 'b', nics.peer); pick.appendChild(sb); prefill(sb, uses, nics.peer);
        pick.appendChild(typed(d, 'b'));
      }
      var nm = el('input'); nm.type = 'text'; nm.size = 12; nm.setAttribute('data-name-dev', d);
      nm.placeholder = 'name here (default: role)';
      nm.setAttribute('aria-label', 'Name of ' + d + ' on the new host');
      nm.title = 'the interface name on this machine, e.g. lan0 (default: named by its role, the old device name is in the report). A letter, then letters, digits, - or _, at most 15.';
      var nl = el('div', 'name on this host: '); nl.appendChild(nm); pick.appendChild(nl);
      row.appendChild(pick);
      if (note) { var n = el('div', note, 'mapnote ok'); row.appendChild(n); }
      macBox.appendChild(row);
    });
  }

  // an interface of this machine that has an address in the network of the export's static address is the likely one: it is chosen and said so
  function prefill(sel, uses, host) {
    var cands = [];
    uses.forEach(function (i) { if (i.V4 && i.V4 !== 'dhcp') { M.sameNet(i.V4, host.nics).forEach(function (n) { if (cands.indexOf(n) < 0) { cands.push(n); } }); } });
    if (cands.length !== 1) { return ''; }
    sel.value = cands[0].mac;
    return 'match found: ' + cands[0].name + ' is in the same network as the old address, so it is selected. Check it.';
  }

  function buildMACs(devs) {
    var pair = hasPeer();
    macBox.appendChild(el('p', 'Choose, for each device, the interface that is cabled to the same network. The MAC is filled in for you, and your choices are applied to the file when you leave this step.', 'mut'));
    mapRows(devs);
    buildHA();
    var warn = el('p', '', 'bad'); warn.id = 'macwarn'; macBox.appendChild(warn);
    var bar = el('p');
    if (nics && !nics.workstation) {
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
      bar.appendChild(sug); bar.appendChild(document.createTextNode(' '));
    }
    var goBtn = el('button', 'Convert again'); goBtn.type = 'button'; goBtn.id = 'macgo'; goBtn.className = 'p';
    goBtn.title = 'writes the chosen MACs into the file' + (pair ? 's' : '');
    goBtn.addEventListener('click', convert); bar.appendChild(goBtn);
    macBox.appendChild(bar);
    macBox.addEventListener('input', checkMACs); macBox.addEventListener('change', checkMACs);
  }

  // ---- step 3: virtual addresses and gateways
  function buildAddrs() {
    var box = document.getElementById('addrs');
    box.textContent = '';
    var hint = el('div', '', 'hint');
    hint.appendChild(el('p', 'CARP addresses are the shared (VIP) addresses of an HA pair: they become ha.vip. An IP alias is an extra address on an interface: it becomes a secondary address, by hand. Gateways are used for the WAN and for static routes.'));
    box.appendChild(hint);
    box.appendChild(el('h3', 'Virtual addresses'));
    if (!ov.VIPs.length) { box.appendChild(el('p', 'None. This export is a single firewall; choose “Standalone” in the form.', 'mut')); }
    else {
      var t = table(['Interface', 'Type', 'Address', 'VHID', 'Skew', 'Becomes']);
      ov.VIPs.forEach(function (v) {
        var r = el('tr');
        td(r, v.Iface); td(r, tag(v.Mode, v.Mode === 'carp' ? 'lan' : '')); td(r, el('code', v.Addr)); td(r, v.VHID || '—'); td(r, v.Mode === 'carp' ? v.AdvSkew : '—');
        td(r, v.Mode === 'carp' ? 'shared HA address (ha.vip)' : v.Mode === 'ipalias' ? 'secondary address: add by hand' : 'not migrated');
        t.appendChild(r);
      });
      box.appendChild(t);
      if (ov.HA) { box.appendChild(el('p', 'This is an HA pair (CARP). With two firewalls, run this page connected to its pair so both files are made.', 'mut')); }
    }
    if (ov.Tunnels.length) { box.appendChild(tunnelTable()); }
    box.appendChild(el('h3', 'Gateways'));
    if (!ov.Gateways.length) { box.appendChild(el('p', 'None found.', 'mut')); }
    else {
      var g = table(['Name', 'Address', 'Interface', 'What dmzd does with it']);
      ov.Gateways.forEach(function (x) {
        var r = el('tr'); td(r, x.Name);
        td(r, x.Dynamic ? tag('dynamic (DHCP / tunnel)', '') : el('code', x.Addr));
        td(r, x.Iface); td(r, x.Uses || (x.Dynamic ? 'learned at run time: nothing to write' : '—')); g.appendChild(r);
      });
      box.appendChild(g);
    }
    box.appendChild(el('h3', 'Static routes'));
    if (!ov.StaticRoutes.length) { box.appendChild(el('p', 'None in the export.', 'mut')); }
    else {
      var rt = table(['Destination', 'Gateway', 'Next hop', 'Interface', 'Description', 'State', 'Becomes']);
      ov.StaticRoutes.forEach(function (x) {
        var r = el('tr', '', x.Fate === 'mapped' ? '' : 'other');
        td(r, el('code', x.Network)); td(r, x.Gateway || '—');
        td(r, x.Via ? el('code', x.Via) : (x.Gateway ? tag('dynamic (DHCP / tunnel)', '') : '—'));
        td(r, x.Iface || '—'); td(r, x.Descr || '—'); td(r, x.Enabled ? 'enabled' : 'disabled');
        td(r, tag(x.Fate === 'mapped' ? 'routes:' : x.Fate === 'disabled' ? 'left out' : 'not migrated', x.Fate === 'mapped' ? 'ok' : 'bad'));
        td(r, x.Why);
        rt.appendChild(r);
      });
      box.appendChild(rt);
    }
    if (ov.BGP) {
      box.appendChild(el('h3', 'BGP'));
      box.appendChild(el('p', 'BGP is enabled in the export. Read-only here: the neighbors and what became of each (routing.bgp); the review step has the route maps and prefix lists.', 'mut'));
      if (!ov.BGPNeighbors.length) { box.appendChild(el('p', 'No neighbor lines.', 'mut')); }
      else {
        var bl = el('ul');
        ov.BGPNeighbors.forEach(function (x) { var li = el('li'); li.appendChild(tag(x.Level === 'mapped' ? 'mapped' : x.Level === 'review' ? 'review' : 'not migrated', x.Level === 'mapped' ? 'ok' : 'bad')); li.appendChild(document.createTextNode(' ' + x.Text)); bl.appendChild(li); });
        box.appendChild(bl);
      }
    }
  }

  // ---- step 4: DHCP and DNS
  function buildSvcs() {
    var box = document.getElementById('svcs');
    box.textContent = '';
    var hint = el('div', '', 'hint');
    hint.appendChild(el('p', 'Each DHCP pool and its fixed addresses (reservations) come across when the pool fits a single range inside the zone. DNS host overrides become dmzd DNS records.'));
    box.appendChild(hint);
    box.appendChild(el('h3', 'DHCP'));
    var served = ov.Interfaces.filter(function (i) { return i.DHCP; });
    if (!served.length) { box.appendChild(el('p', 'No DHCP server is enabled in the export.', 'mut')); }
    else {
      var t = table(['Interface', 'Network', 'Pool', 'Reservations']);
      served.forEach(function (i) { var r = el('tr'); td(r, i.Key + (i.Descr ? ' (' + i.Descr + ')' : '')); td(r, el('code', i.V4 || '—')); td(r, el('code', i.DHCP)); td(r, i.Reservations); t.appendChild(r); });
      box.appendChild(t);
    }
    box.appendChild(el('h3', 'DNS'));
    box.appendChild(el('p', ov.DNS.Enabled ? 'The resolver is enabled with ' + ov.DNS.Hosts + ' host override(s).' : 'The resolver is not enabled in the export.', 'mut'));
  }

  // ---- step 5: the report, the file, the hand-off
  function byLevel(items) {
    var box = el('div');
    var counts = el('div', '', 'cnt');
    [['review', 'to review', 'bad'], ['unmapped', 'not migrated', ''], ['mapped', 'mapped', 'ok'], ['off', 'off in the export', '']].forEach(function (L) {
      var n = items.filter(function (i) { return i.Level === L[0]; }).length;
      if (!n && L[0] === 'off') { return; }
      counts.appendChild(tag(n + ' ' + L[1], L[2]));
    });
    box.appendChild(counts);
    [['review', 'To review or fill in', true], ['unmapped', 'Not migrated', false], ['mapped', 'Mapped', false], ['off', 'Off or empty in the export (nothing to carry over)', false]].forEach(function (L) {
      var list = items.filter(function (i) { return i.Level === L[0]; });
      if (!list.length) { return; }
      var d = el('details', '', 'items'); d.open = L[2];
      d.appendChild(el('summary', L[1] + ' (' + list.length + ')'));
      var ul = el('ul');
      list.forEach(function (i) { var li = el('li'); li.appendChild(el('b', i.Area + ': ')); li.appendChild(document.createTextNode(i.Text.split('\n')[0])); ul.appendChild(li); });
      d.appendChild(ul); box.appendChild(d);
    });
    return box;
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
    var b = el('button', 'Review and edit in webbs'); b.type = 'button'; b.id = 'edit-go'; b.className = 'p';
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
    ov = JSON.parse(first.overview);
    ['Interfaces', 'VIPs', 'Gateways', 'StaticRoutes', 'Tunnels', 'BGPNeighbors'].forEach(function (k) { ov[k] = ov[k] || []; });
    ov.DNS = ov.DNS || {};
    var items = JSON.parse(first.items) || [];
    say(first.mapped + ' mapped, ' + first.review + ' to review, ' + first.unmapped + ' not migrated. Nothing left this computer.', false);
    // the devices that still have a MAC placeholder
    var seen = {}, order = [], re = /FILL-IN-MAC-OF-([A-Za-z0-9_.-]+)/g, mm;
    results.forEach(function (x) {
      if (!x.r.yaml) { return; }
      re.lastIndex = 0;
      while ((mm = re.exec(x.r.yaml)) !== null) { if (!seen[mm[1]]) { seen[mm[1]] = true; order.push(mm[1]); } }
    });
    buildBrief(order);
    if (order.length && !macBox.querySelector('select, input')) { buildMACs(order); checkMACs(); }
    buildAddrs(); buildSvcs();
    out.appendChild(byLevel(items));
    results.forEach(function (x) { if (x.r.error) { out.appendChild(el('p', x.heading + ': ' + x.r.error, 'bad')); } else { out.appendChild(result(x.heading, x.file, x.r)); } });
    if (first.yaml) { out.appendChild(handoff(results)); }
    unlock();
    mark(2, order.length ? 'todo' : 'done'); mark(3, 'done'); mark(4, 'done'); mark(5, first.errors.length ? 'todo' : 'done');
    if (cur === 1) { go(2); }
  }

  async function convert() {
    if (text === null) { return; }
    try {
      say('Converting in this browser...', false);
      await load();
      await loadNICs();
      var pair = hasPeer();
      var made = sig();
      var results = [{ heading: pair ? 'gateway.yml for this firewall (' + nics.self.name + ')' : 'gateway.yml', file: 'gateway.yml',
                       r: globalThis.dmzMigrate(text, collect('a'), pair ? 'a' : '', collectNames(), collectHA('a') || {}) }];
      if (pair && Object.keys(collect('b')).length) {
        results.push({ heading: 'gateway.yml for its pair (' + nics.peer.name + ')', file: 'gateway-' + nics.peer.name + '.yml',
                       r: globalThis.dmzMigrate(text, collect('b'), 'b', collectNames(), collectHA('b') || {}) });
      }
      show(results);
      lastSig = made;
    } catch (err) { say('The converter did not start: ' + err, true); }
  }

  picker.addEventListener('change', function () {
    var f = picker.files && picker.files[0];
    if (!f) { return; }
    if (f.size > 64 * 1024 * 1024) { say('That file is too large for an OPNsense export.', true); return; }
    f.text().then(function (t) { text = t; macBox.textContent = ''; convert(); });
  });
  say('Choose the config.xml you exported from OPNsense or pfSense. It is read here and never uploaded.', false);
}());
