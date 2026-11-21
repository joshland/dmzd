// SPDX-License-Identifier: GPL-2.0-only
// The MAC helpers of the OPNsense import page (R-WEB-30): pure functions, no page access, so that node can test them.
// An export has no MAC addresses; the page offers the interfaces of this machine (and of the paired one) to fill the placeholders from.
(function (root) {
  'use strict';
  var MACRE = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/;

  function norm(s) { return String(s || '').trim().toLowerCase().replace(/-/g, ':'); }
  function validMAC(s) { return MACRE.test(norm(s)); }

  // describe is the text of one interface in a choice list: "ens18  bc:24:11:8e:ae:6e  link up  10.76.2.34".
  function describe(nic) {
    var parts = [nic.name, nic.mac, nic.carrier ? 'link up' : 'no link'];
    if (nic.ipv4 && nic.ipv4.length) { parts.push(nic.ipv4.join(', ')); }
    return parts.join('  ');
  }

  // duplicates lists the MACs that are given to more than one device: {dev: mac} -> [mac, ...] (each once, lower case).
  function duplicates(assign) {
    var seen = {}, dup = {};
    Object.keys(assign || {}).forEach(function (d) {
      var m = norm(assign[d]);
      if (!m) { return; }
      if (seen[m]) { dup[m] = true; }
      seen[m] = true;
    });
    return Object.keys(dup).sort();
  }

  // suggest gives the devices, in the order of the export, the interfaces in the order of their names, one each: a starting point the admin checks, never an
  // answer. Devices beyond the interfaces get nothing.
  function suggest(devs, nics) {
    var list = (nics || []).slice().sort(function (a, b) { return a.name < b.name ? -1 : a.name > b.name ? 1 : 0; });
    var out = {};
    (devs || []).forEach(function (d, i) { if (list[i]) { out[d] = list[i].mac; } });
    return out;
  }

  // problems says what is wrong with the MACs given for one node: {dev: text}, or [] when they can be used. Empty ones are not wrong (the placeholder stays).
  function problems(assign) {
    var out = [];
    Object.keys(assign || {}).forEach(function (d) {
      var m = assign[d];
      if (m && !validMAC(m)) { out.push('The MAC for ' + d + ' (' + m + ') is not six hex pairs like aa:bb:cc:dd:ee:ff.'); }
    });
    duplicates(assign).forEach(function (m) { out.push('The MAC ' + m + ' is given to more than one device.'); });
    return out;
  }

  // nameProblems says what is wrong with the interface names the admin typed (R-MIG-13): {dev: name} -> [text]. The rule is the validator's (internal/validate
  // reIfname): a lower-case letter, then lower-case letters, digits, - or _, at most 15; no reserved word; no name twice.
  var NAMERE = /^[a-z][a-z0-9_-]{0,14}$/;
  var RESERVED = { lan: 1, wan: 1, local: 1, any: 1, self: 1, ha: 1, all: 1 };
  function nameProblems(names) {
    var out = [], seen = {};
    Object.keys(names || {}).forEach(function (d) {
      var n = names[d];
      if (!n) { return; }
      if (!NAMERE.test(n) || RESERVED[n]) { out.push('The name ' + n + ' for ' + d + ' is not a valid interface name (a lower-case letter, then letters, digits, - or _, at most 15, not a reserved word).'); }
      else if (seen[n]) { out.push('The name ' + n + ' is given to more than one device.'); }
      seen[n] = true;
    });
    return out;
  }

  function ip4(s) {
    var m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)/.exec(String(s || ''));
    if (!m) { return null; }
    return ((+m[1]) * 16777216) + ((+m[2]) << 16) + ((+m[3]) << 8) + (+m[4]);
  }

  // sameNet is the interfaces that have an IPv4 address inside the network of cidr ("10.20.0.2/24", an address of the export): a hint, the admin decides.
  function sameNet(cidr, nics) {
    var m = /^([\d.]+)\/(\d+)$/.exec(String(cidr || ''));
    if (!m) { return []; }
    var bits = +m[2], a = ip4(m[1]);
    if (a === null || bits < 1 || bits > 32) { return []; }
    var mask = bits === 32 ? 0xffffffff : (0xffffffff << (32 - bits)) >>> 0;
    return (nics || []).filter(function (n) {
      return (n.ipv4 || []).some(function (x) { var v = ip4(x); return v !== null && ((v & mask) >>> 0) === ((a & mask) >>> 0); });
    });
  }

  var api = { sameNet: sameNet, validMAC: validMAC, norm: norm, describe: describe, duplicates: duplicates, suggest: suggest, problems: problems, nameProblems: nameProblems };
  if (typeof module !== 'undefined' && module.exports) { module.exports = api; }
  root.DmzMacs = api;
}(typeof globalThis !== 'undefined' ? globalThis : this));
