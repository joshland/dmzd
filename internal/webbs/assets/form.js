// SPDX-License-Identifier: GPL-2.0-only
// The form page (R-WEB-17). Everything here is an extra: the page is a plain form that posts to /draft and works without it. The script
// keeps the fixed octets of each network in step with the network field, adds and removes zones, and keeps the draft beside the form
// current. It sends the form only to this server, the same post the Check button makes.
(function () {
  'use strict';
  document.documentElement.classList.add('js');
  var form = document.getElementById('f');
  var draft = document.getElementById('draft');
  if (!form) { return; }

  // fixed octets of a network: the ones its prefix covers, at least one and at most three (the same rule as plan.go Prefix)
  function split(base) {
    var m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec((base || '').trim());
    if (!m) { return null; }
    var bits = +m[5], n = Math.min(3, Math.max(1, Math.floor(bits / 8)));
    var bytes = [+m[1], +m[2], +m[3], +m[4]];
    var mask = bits === 0 ? 0 : (0xFFFFFFFF << (32 - bits)) >>> 0;
    var ip = (((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0) & mask;
    var o = [ip >>> 24, (ip >>> 16) & 255, (ip >>> 8) & 255, ip & 255];
    return { pre: o.slice(0, n).join('.') + '.', len: '/' + bits };
  }
  // an IPv6 /64 whose low 64 bits are clear: the text before the host part is the address up to its "::" (plan.go Prefix6)
  function split6(base) {
    var m = /^([0-9a-f:]+::)\/64$/i.exec((base || '').trim());
    return m ? { pre: m[1].toLowerCase(), len: '/64' } : null;
  }
  function labels() {
    var spans = form.querySelectorAll('[data-pre-of], [data-len-of]');
    for (var i = 0; i < spans.length; i++) {
      var s = spans[i], isLen = s.hasAttribute('data-len-of');
      var f = form.elements[s.getAttribute(isLen ? 'data-len-of' : 'data-pre-of')];
      var name = s.getAttribute(isLen ? 'data-len-of' : 'data-pre-of');
      var sp = f ? (/_v6_prefix$/.test(name) ? split6(f.value) : split(f.value)) : null;
      if (isLen) {
        // only a CIDR field shows the length: the server drew a bare-address field with an empty length, and it stays so
        if (s.getAttribute('data-cidr') === '1') { s.textContent = sp ? sp.len : ''; }
      } else {
        s.textContent = sp ? sp.pre : '';
      }
    }
  }

  // zones: a row with no name, NIC or VLAN is hidden until it is added
  function zoneEls(n) { return form.querySelectorAll('[data-zone="' + n + '"]'); }
  function setZone(n, on) {
    var els = zoneEls(n);
    for (var i = 0; i < els.length; i++) { els[i].classList.toggle('off', !on); }
  }
  document.getElementById('addzone').addEventListener('click', function () {
    for (var n = 1; n <= 2; n++) {
      var el = zoneEls(n)[0];
      if (el && el.classList.contains('off')) { setZone(n, true); form.elements['zone' + n + '_name'].focus(); return; }
    }
  });
  form.addEventListener('click', function (e) {
    var n = e.target.getAttribute && e.target.getAttribute('data-rmzone');
    if (!n) { return; }
    var els = zoneEls(n);
    for (var i = 0; i < els.length; i++) {
      var f = els[i].querySelectorAll('input[type=text], input:not([type]), select');
      for (var j = 0; j < f.length; j++) { f[j].value = ''; }
      var c = els[i].querySelectorAll('input[type=checkbox]');
      for (var k = 0; k < c.length; k++) { c[k].checked = false; }
    }
    setZone(+n, false);
    refresh();
  });

  // the draft beside the form: the same post as the Check button, swapped into the page when it comes back
  var timer = null, seq = 0;
  function refresh() {
    var mine = ++seq;
    fetch('/draft', { method: 'POST', body: new URLSearchParams(new FormData(form)), headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, credentials: 'same-origin' })
      .then(function (r) { return r.ok ? r.text() : null; })
      .then(function (t) {
        if (t === null || mine !== seq) { return; }
        var d = new DOMParser().parseFromString(t, 'text/html').getElementById('draft');
        if (d) { draft.innerHTML = d.innerHTML; }
      })
      .catch(function () { /* the Check button still works */ });
  }
  form.addEventListener('input', function () { labels(); clearTimeout(timer); timer = setTimeout(refresh, 400); });
  form.addEventListener('change', function () { clearTimeout(timer); timer = setTimeout(refresh, 100); });
  labels();
})();
