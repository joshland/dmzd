// SPDX-License-Identifier: GPL-2.0-only

package webbs

// The pages are plain HTML. The scripts are the import page's (R-WEB-16) and the form's extras (R-WEB-17), both served from this origin (CSP
// script-src 'self'); the form posts and works without its script. Every value is escaped by html/template.

const pageHTML = `
{{define "head"}}<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>dmzd web bootstrap</title>
<link rel="stylesheet" href="/style.css">
</head>
<body>
<header><h1>dmzd web bootstrap</h1><p class="mut">First configuration of this firewall. Nothing is applied here: the draft is saved to a file, and the installation is offered on the console.</p></header>
<main>{{end}}

{{define "headw"}}<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>dmzd web bootstrap</title>
<link rel="stylesheet" href="/style.css">
</head>
<body class="wide">
<main class="widemain">{{end}}

{{define "footw"}}</main>
</body>
</html>{{end}}

{{define "foot"}}</main>
</body>
</html>{{end}}

{{define "import"}}{{template "head"}}
<section>
<h2>Import an OPNsense config</h2>
{{if .HasModule}}
<p>The export is converted <strong>in this browser</strong>. It is not uploaded: this server has no upload and never sees the file or the passwords in it.</p>
<p><input type="file" id="export" accept=".xml,text/xml" aria-label="OPNsense config.xml"></p>
<p id="status" class="mut"></p>
<div id="macs"></div>
<div id="result"></div>
<script src="/assets/wasm_exec.js"></script>
<script src="/assets/macs.js"></script>
<script src="/assets/migrate.js"></script>
{{else}}
<p class="bad">This build of dmzd-webbs has no browser migrator. Use <code>dmzctl migrate opnsense --in config.xml --out DIR</code> on the admin machine.</p>
{{end}}
<p><a href="/">Back to the form</a></p>
</section>
{{template "foot"}}{{end}}

{{define "login"}}{{template "head"}}
<section>
<h2>Enter the code</h2>
<p>The code is printed on the console where <code>dmzd-webbs</code> runs. It works once.</p>
{{if .Failed}}<p class="bad">That code is wrong. {{.Left}} attempt(s) left before the server stops.</p>{{end}}
<form method="post" action="/login">
<label>Code <input name="code" autocomplete="off" autofocus required maxlength="16" size="12"></label>
<button type="submit">Continue</button>
</form>
</section>
{{template "foot"}}{{end}}

{{define "form"}}{{template "headw"}}
<div class="layout">
<form id="f" method="post" action="/draft" class="formcol{{if .Paired}} paired{{end}}">
<div class="topbar">
<div class="seg">
<label class="stdalone{{if .Paired}} off{{end}}"{{if .Paired}} title="Standalone is disabled: this node is paired with {{.PeerName}}, so it is set up as one of an HA pair."{{end}}><input type="radio" name="topology" id="t-standalone" value="standalone" {{if eq .F.Topology "standalone"}}checked{{end}}{{if .Paired}} disabled{{end}}>Standalone</label>
<label><input type="radio" name="topology" id="t-vip" value="vip-ha" {{if eq .F.Topology "vip-ha"}}checked{{end}}>HA · static VIP</label>
<label><input type="radio" name="topology" id="t-shared" value="shared-ha" {{if eq .F.Topology "shared-ha"}}checked{{end}}>HA · shared WAN</label>
</div>
<a href="/import" class="mut">Import an OPNsense config…</a>
</div>

<details class="plan" open>
<summary>Network plan <span class="mut">the same on both nodes of a pair: write each network once</span></summary>
<div class="planbody">
<table class="plant"><thead><tr><th>Network</th><th>Interface name</th><th>IPv4 network</th><th>Addressing</th><th>Services</th><th class="v6row">IPv6</th></tr></thead><tbody>
<tr><td class="k">WAN</td>
<td><input name="wan_name" value="{{.F.WANName}}" required></td>
<td><input class="staticonly" name="wan_base" value="{{.P.wan_base}}" placeholder="203.0.113.0/29"></td>
<td><div class="svc"><label><input type="radio" name="wan_mode" id="wm-static" value="static" {{if ne .P.wan_mode "dhcp"}}checked{{end}}>static</label> <label><input type="radio" name="wan_mode" id="wm-dhcp" value="dhcp" {{if eq .P.wan_mode "dhcp"}}checked{{end}}>dhcp</label>
<input class="staticonly" name="wan_gateway" value="{{.F.WANGateway}}" placeholder="gateway 203.0.113.1" size="16"></div></td>
<td class="mut">—</td>
<td class="v6row"><div class="svc v6wan"><label class="v6pick"><input type="checkbox" name="v6_wan" {{if eq .P.v6_wan "on"}}checked{{end}}>on</label>
<select name="wan_v6_mode"><option value="slaac" {{if ne .P.wan_v6_mode "static"}}selected{{end}}>slaac</option><option value="static" {{if eq .P.wan_v6_mode "static"}}selected{{end}}>static</option></select>
<input class="v6static" name="wan_v6_address" value="{{.P.wan_v6_address}}" placeholder="2001:db8:0:1::2/64" size="18">
<input class="v6static" name="wan_v6_gateway" value="{{.P.wan_v6_gateway}}" placeholder="gateway" size="12"></div>
<span class="mut v6pairnote">not with a pair (a 6in4 tunnel only)</span></td></tr>
<tr><td class="k">LAN</td>
<td><input name="lan_name" value="{{.F.LANName}}" required></td>
<td><input name="lan_base" value="{{.P.lan_base}}" placeholder="10.10.0.0/24" required></td>
<td class="mut">static</td>
<td><div class="svc rg-lan"><label><input type="checkbox" name="dhcp" {{if .F.DHCP}}checked{{end}}>DHCP</label>
<span class="rg">{{template "hf" (hf .P "dhcp_from" "lan_base" false)}}–{{template "hf" (hf .P "dhcp_to" "lan_base" false)}}</span>
<label><input type="checkbox" name="lan_dns" {{if .F.LANDNS}}checked{{end}}>DNS</label></div></td>
<td class="v6row"><div class="svc"><label class="v6pick"><input type="checkbox" name="v6_lan" {{if eq .P.v6_lan "on"}}checked{{end}}>on</label>
<input name="lan_v6_prefix" value="{{.P.lan_v6_prefix}}" placeholder="2001:db8:1::/64" size="20"></div></td></tr>
<tr class="haonly"><td class="k">HA link</td>
<td><input name="ha_name" value="{{.F.HAName}}"></td>
<td><input name="ha_base" value="{{.P.ha_base}}" placeholder="192.168.255.0/30"></td>
<td class="mut">static</td><td class="mut">—</td><td class="v6row mut">link-local only</td></tr>
{{range .Zones}}{{$n := .N}}<tr class="zone{{if and (not .Z.Name) (not .Z.MAC) (not .Z.VLAN)}} off{{end}}" data-zone="{{.N}}"><td class="k">Zone {{.N}}</td>
<td><input name="zone{{.N}}_name" value="{{.Z.Name}}"></td>
<td><input name="zone{{.N}}_base" value="{{index $.P (printf "zone%d_base" .N)}}" placeholder="10.30.0.0/24"></td>
<td><label><input type="checkbox" name="zone{{.N}}_towan" {{if .Z.ToWAN}}checked{{end}}>internet</label></td>
<td><div class="svc"><label><input type="checkbox" name="zone{{.N}}_dhcp" {{if .Z.DHCP}}checked{{end}}>DHCP</label>
<span class="rg">{{template "hf" (hf $.P (printf "zone%d_dhcp_from" .N) (printf "zone%d_base" .N) false)}}–{{template "hf" (hf $.P (printf "zone%d_dhcp_to" .N) (printf "zone%d_base" .N) false)}}</span>
<label><input type="checkbox" name="zone{{.N}}_dns" {{if .Z.DNS}}checked{{end}}>DNS</label>
<button type="button" class="x" data-rmzone="{{.N}}" title="Remove this zone">✕</button></div></td>
<td class="v6row"><div class="svc"><label class="v6pick"><input type="checkbox" name="v6_zone{{.N}}" {{if eq (index $.P (printf "v6_zone%d" .N)) "on"}}checked{{end}}>on</label>
<input name="zone{{.N}}_v6_prefix" value="{{index $.P (printf "zone%d_v6_prefix" .N)}}" placeholder="2001:db8:30::/64" size="20"></div></td></tr>
{{end}}
</tbody></table>
<p class="planbar"><label class="inl">IPv6 <select name="v6_mode" id="v6mode"><option value="off" {{if or (eq .P.v6_mode "off") (eq .P.v6_mode "")}}selected{{end}}>off</option><option value="all" {{if eq .P.v6_mode "all"}}selected{{end}}>on all interfaces</option><option value="choose" {{if eq .P.v6_mode "choose"}}selected{{end}}>choose per interface</option></select></label><span class="mut">Below, each node needs only its own variable octets.</span> <button type="button" id="addzone" class="jsonly">+ Add zone</button></p>
</div></details>

{{if .Paired}}<div class="pairbar"><span>Paired with <b>{{.PeerName}}</b> ({{.PeerWhere}}). Both nodes are set here; the peer's file is sent to it when you save.</span> <a href="/pair">Find another peer</a></div>
{{else if .PairOn}}<div class="pairbar mut"><span>Setting up a pair? Look for the other node on the link and set both here.</span> <a href="/pair" class="btnlink">Find peer…</a></div>{{end}}
{{if .PairedBy}}<div class="pairbar"><span>{{.PairedBy}} paired with this node and is setting it up: its draft will arrive here.</span></div>{{end}}
<div class="nodes{{if .Paired}} two{{end}}">
{{template "node" .Node0}}{{if .Paired}}{{template "node" .Node1}}{{end}}
</div>

<section class="card shared haonly"><h2>VRRP and shared addresses <span class="mut">the same on both nodes</span></h2>
<p class="mut">The VRRP password and the sync key are made by <code>dmzctl bootstrap</code>, not here.</p>
<div class="row3">
<label>VRRP id <input name="vrid" value="{{.F.VRID}}" size="4"></label>
<label class="viponly">Shared WAN address {{template "hf" (hf .P "vip_wan" "wan_base" true)}}</label>
<label>Shared LAN gateway {{template "hf" (hf .P "vip_lan" "lan_base" true)}}</label>
<label class="v6row haonly">Shared LAN IPv6 gateway {{template "hf" (hf .P "vip_lan6" "lan_v6_prefix" true)}}</label>
{{if not .Paired}}<label class="sharedonly">The other node's own LAN address {{template "hf" (hf .P "peer_lan" "lan_base" false)}}</label>{{end}}
<label class="sharedonly">Witness on the LAN, optional {{template "hf" (hf .P "witness" "lan_base" false)}}</label>
</div></section>
<div class="row"><button type="submit" class="p">Check the draft</button></div>
</form>

<aside id="draft" class="pv">
{{if .Messages}}<section class="card bad"><h2>Not valid yet</h2><ul>{{range .Messages}}<li>{{.}}</li>{{end}}</ul></section>{{end}}
{{if .Valid}}<section class="card"><h2>Draft</h2>
{{if .Paired}}<div class="ycap a">this node</div><pre class="ya">{{.YAML}}</pre>
<div class="ycap b">{{.PeerName}} · the peer</div><pre class="yb">{{.PeerYAML}}</pre>{{else}}<pre>{{.YAML}}</pre>{{end}}
<form method="post" action="/save">
{{range .Hidden}}<input type="hidden" name="{{.K}}" value="{{.V}}">
{{end}}<button type="submit" class="p">{{if .Paired}}Save both{{else}}Save gateway.yml{{end}}</button>
</form></section>
{{else if not .Messages}}<section class="card"><h2>Draft</h2><p class="mut">The draft appears here when you check it.</p></section>{{end}}
</aside>
</div>
<script src="/assets/form.js"></script>
{{template "footw"}}{{end}}

{{define "node"}}<section class="col{{if .Peer}} b{{end}}">
{{if .Paired}}<div class="nodehead"><span>{{.Title}}</span><span class="mut">{{.Where}}</span></div>{{end}}
<div class="grid">
<section class="card"><h2>{{if .Peer}}The peer{{else}}This node{{end}}</h2>
<label>Hostname <input name="{{$.Pfx}}hostname" value="{{.F.Hostname}}" required maxlength="63"></label>
<label class="haonly">Role <select name="{{$.Pfx}}role"{{if $.Peer}} disabled{{end}}><option value="primary" {{if eq .F.Role "primary"}}selected{{end}}>primary</option><option value="secondary" {{if eq .F.Role "secondary"}}selected{{end}}>secondary</option></select></label>
</section>

<section class="card"><h2>Interfaces found</h2>
{{if .NICs}}
<table class="nics"><thead><tr><th>Name</th><th>MAC</th><th>Link</th></tr></thead><tbody>
{{range .NICs}}<tr><td>{{.Name}}</td><td><code>{{.MAC}}</code></td><td>{{if .Carrier}}<span class="ok">link up</span>{{else}}<span class="mut">no link</span>{{end}}</td></tr>
{{end}}</tbody></table>
<p class="mut">Each network below takes its NIC by MAC. A NIC with no link has its cable out; the draft is still valid.</p>
{{else}}
<p class="bad">No physical interface is listed. Type each MAC address in the fields below.</p>
{{end}}</section>

<section class="card"><h2>WAN</h2>
<label>NIC {{if .NICs}}<select name="{{$.Pfx}}wan_mac" required>{{template "nicopts" (nicArgs $.NICs .F.WANMAC)}}</select>{{else}}<input name="{{$.Pfx}}wan_mac" value="{{.F.WANMAC}}" placeholder="aa:bb:cc:dd:ee:01" required size="18">{{end}}</label>
<label class="staticonly">This node's address {{template "hf" (hfn $ "wan_address" "wan_base" true)}}</label>
<label>DNS servers <input name="{{$.Pfx}}wan_dns" value="{{range $i, $d := .F.WANDNS}}{{if $i}}, {{end}}{{$d}}{{end}}" placeholder="9.9.9.9, 149.112.112.112"></label>
<details><summary>Redundant bond</summary><label>Second NIC (active-backup, optional) {{if .NICs}}<select name="{{$.Pfx}}wan_mac2"><option value="">none (one NIC)</option>{{template "nicopts" (nicArgs $.NICs .F.WANMAC2)}}</select>{{else}}<input name="{{$.Pfx}}wan_mac2" value="{{.F.WANMAC2}}" size="18">{{end}}</label></details>
</section>

<section class="card"><h2>LAN</h2>
<label>NIC {{if .NICs}}<select name="{{$.Pfx}}lan_mac" required>{{template "nicopts" (nicArgs $.NICs .F.LANMAC)}}</select>{{else}}<input name="{{$.Pfx}}lan_mac" value="{{.F.LANMAC}}" placeholder="aa:bb:cc:dd:ee:02" required size="18">{{end}}</label>
<label>This node's address {{template "hf" (hfn $ "lan_address" "lan_base" true)}}</label>
<label class="v6row v6lan">This node's IPv6 address {{template "hf" (hfn $ "lan_v6_address" "lan_v6_prefix" true)}}</label>
<details><summary>Redundant bond and VLAN</summary>
<label>Second NIC (active-backup, optional) {{if .NICs}}<select name="{{$.Pfx}}lan_mac2"><option value="">none (one NIC)</option>{{template "nicopts" (nicArgs $.NICs .F.LANMAC2)}}</select>{{else}}<input name="{{$.Pfx}}lan_mac2" value="{{.F.LANMAC2}}" size="18">{{end}}</label>
<label>VLAN id on the LAN trunk (0 = untagged) <input name="{{$.Pfx}}lan_vlan" value="{{.F.LANVLAN}}" size="4"></label></details>
</section>

<section class="card haonly"><h2>HA link</h2>
<label>NIC {{if .NICs}}<select name="{{$.Pfx}}ha_mac">{{template "nicopts" (nicArgs $.NICs .F.HAMAC)}}</select>{{else}}<input name="{{$.Pfx}}ha_mac" value="{{.F.HAMAC}}" placeholder="aa:bb:cc:dd:ee:03" size="18">{{end}}</label>
<label>This node's address {{template "hf" (hfn $ "ha_address" "ha_base" true)}}</label>
{{if not $.Paired}}<label>The other node's address {{template "hf" (hfn $ "ha_peer" "ha_base" false)}}</label>{{end}}
</section>

{{range .Zones}}<section class="card zone{{if and (not .Z.Name) (not .Z.MAC) (not .Z.VLAN)}} off{{end}}" data-zone="{{.N}}"><h2>Zone {{.N}} <span class="mut">isolated by default</span></h2>
<label>NIC {{if $.NICs}}<select name="{{$.Pfx}}zone{{.N}}_nic"><option value="">none</option>{{template "nicopts" (nicArgs $.NICs .Z.MAC)}}</select>{{else}}<input name="{{$.Pfx}}zone{{.N}}_nic" value="{{.Z.MAC}}" size="18">{{end}}</label>
<label>VLAN id on the LAN trunk, instead of a NIC (0 = none) <input name="{{$.Pfx}}zone{{.N}}_vlan" value="{{if .Z.VLAN}}{{.Z.VLAN}}{{end}}" size="4"></label>
<label>This node's address {{template "hf" (hfn $ (printf "zone%d_address" .N) (printf "zone%d_base" .N) true)}}</label>
<label class="v6row">This node's IPv6 address {{template "hf" (hfn $ (printf "zone%d_v6_address" .N) (printf "zone%d_v6_prefix" .N) true)}}</label>
</section>
{{end}}

</div></section>{{end}}

{{define "hf"}}<span class="hf"><span class="pre" data-pre-of="{{.Base}}">{{.Pre}}</span><input name="{{.Name}}_host" value="{{.Val}}" size="4" data-field="{{.Name}}"><span class="suf" data-len-of="{{.Base}}"{{if .CIDR}} data-cidr="1"{{end}}>{{if .CIDR}}{{.Len}}{{end}}</span></span>{{end}}

{{define "nicopts"}}{{range .NICs}}<option value="{{.MAC}}" {{if eq .MAC $.Cur}}selected{{end}}>{{.Name}} · {{.MAC}} · {{if .Carrier}}link up{{else}}no link{{end}}</option>{{end}}{{end}}

{{define "saved"}}{{template "head"}}
<section>
<h2>Saved</h2>
<p>The draft is at <code>{{.Saved}}</code>.</p>
{{if .PeerSaved}}<p><b>{{.PeerName}}</b> took its own draft and saved it at <code>{{.PeerSaved}}</code> on that node. Its console offers the install; or run <code>sudo dmzd-webbs install {{.PeerSaved}}</code> there.</p>{{end}}
<p>Back on the console, confirm whether to install it. Then close this page.</p>
{{if and (ne .F.Topology "standalone") (not .PeerSaved)}}<p>This is one node of a pair. Write the same shared addresses on the other node (run this on it, with its own addresses), then pair the two with <code>dmzctl bootstrap</code> (docs/HA-SETUP.md).</p>{{end}}
{{if .PeerSaved}}<p>Both files are written. Install each on its own node, then pair the two with <code>dmzctl bootstrap</code> (docs/HA-SETUP.md).</p>{{end}}
</section>
{{template "foot"}}{{end}}

{{define "pair"}}{{template "head"}}
<section>
<h2>Find the other node</h2>
{{if .Linked}}<p class="ok">Paired with <b>{{.Linked}}</b>. <a href="/">Go to the form.</a></p>{{end}}
{{if .PairErr}}<p class="bad">Pairing is not available: {{.PairErr}}</p>
<p class="mut">dmzd-webbs tries again by itself every few seconds; no restart is needed once this is fixed.</p>
<form method="post" action="/pair/recheck"><button type="submit" class="p">Check again</button></form>
{{else if .Off}}<p class="bad">Too many wrong codes were sent to this node: pairing is switched off until dmzd-webbs is started again. The form still works.</p>
{{else}}
<p>This node's pairing code, for the other node's admin to type: <code class="code">{{.Code}}</code> <span class="mut">(it works once; it is not the login code)</span></p>
<p class="mut">Listening for the other node on {{range $i, $a := .Addrs}}{{if $i}}, {{end}}<code>{{$a}}</code>{{end}}. Nothing secret is announced on the link.</p>
<form method="post" action="/pair/search"><button type="submit" class="p">Search for the other node</button></form>
{{if .Msg}}<p class="bad">{{.Msg}}</p>{{end}}
{{if .Found}}
<form method="post" action="/pair/connect">
{{range $i, $p := .Found}}<label class="peer"><input type="radio" name="peer" value="{{$i}}" {{if eq $i 0}}checked{{end}}> <b>{{$p.Name}}</b> <code>{{$p.Addr}}</code> <span class="mut">certificate {{$p.FP}}</span></label>
{{end}}
<label>The pairing code shown on that node's console <input name="code" autocomplete="off" autofocus required maxlength="16" size="12"></label>
<p class="mut">Up to three wrong codes are allowed; then that node refuses this one for a while. Nothing here stops the server.</p>
<button type="submit" class="p">Pair</button>
</form>
{{end}}
{{end}}
<p><a href="/">Back to the form</a></p>
</section>
{{template "foot"}}{{end}}
`

const styleCSS = `
:root { color-scheme: light dark; --fg: #1d2330; --bg: #f4f5f7; --card: #fff; --mut: #6b7385; --line: #dfe3ea; --bad: #b3261e; --ok: #1a7f4b; --p: #2557c7; --pbg: #e8eefc; --both: #7a3fc4; --code: #f0f2f6; }
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) { --fg: #e6e9f0; --bg: #101318; --card: #181c24; --mut: #8b93a5; --line: #2a303c; --bad: #ff7b72; --ok: #4ccf8b; --p: #7fa6ff; --pbg: #1f2a47; --both: #c39bff; --code: #12151b; } }
body { font: 15px/1.45 system-ui, sans-serif; color: var(--fg); background: var(--bg); margin: 0; padding: 16px; }
main, header { max-width: 42rem; margin: 0 auto; }
body.wide { padding: 12px 16px; }
main.widemain { max-width: 1700px; }
h1 { font-size: 1.4rem; margin: .5rem 0; }
h2 { font-size: 1.1rem; }
fieldset { border: 1px solid var(--mut); border-radius: 6px; margin: 12px 0; padding: 8px 12px; }
legend { padding: 0 4px; }
label { display: block; margin: 6px 0; }
input, select { font: inherit; color: var(--fg); background: var(--bg); border: 1px solid var(--line); border-radius: 6px; padding: 4px 6px; max-width: 100%; box-sizing: border-box; }
input:focus, select:focus { outline: 2px solid var(--p); outline-offset: -1px; }
input[type=checkbox], input[type=radio] { margin-right: 6px; }
button { font: inherit; padding: 6px 14px; border-radius: 6px; border: 1px solid var(--line); background: transparent; color: var(--fg); cursor: pointer; }
button.p { background: var(--p); border-color: var(--p); color: #fff; }
button.x { border: 0; padding: 0 6px; color: var(--mut); }
pre { overflow: auto; background: var(--code); border: 1px solid var(--line); padding: 10px; border-radius: 8px; font-size: 12px; }
a { color: var(--p); }
.mut { color: var(--mut); }
.bad { color: var(--bad); }
.ok { color: var(--ok); }
.row { margin-top: 10px; }
section { margin: 0 0 12px; }

/* the wide form page (R-WEB-17) */
.layout { display: grid; grid-template-columns: minmax(0, 1fr) 420px; gap: 16px; align-items: start; }
.topbar { display: flex; gap: 16px; align-items: center; justify-content: space-between; margin-bottom: 12px; }
.seg { display: flex; border: 1px solid var(--line); border-radius: 8px; overflow: hidden; background: var(--card); }
.seg label { margin: 0; padding: 6px 14px; cursor: pointer; border-right: 1px solid var(--line); color: var(--mut); }
.seg label:last-child { border: 0; }
.seg input { display: none; }
.seg label:has(input:checked) { background: var(--pbg); color: var(--p); font-weight: 600; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 12px; align-items: start; margin-bottom: 12px; }
.card { background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 12px 14px; margin: 0; }
.card h2 { font-size: 12px; text-transform: uppercase; letter-spacing: .05em; color: var(--mut); margin: 0 0 8px; }
.card.shared { border-left: 4px solid var(--both); margin-bottom: 12px; }
.card.shared h2 { color: var(--both); }
.card.bad { border-color: var(--bad); }
.card label { font-size: 12px; color: var(--mut); }
.card label input, .card label select { display: block; width: 100%; margin-top: 2px; font-size: 14px; color: var(--fg); }
.card input[type=checkbox], .card input[type=radio] { display: inline; width: auto; }
.card ul { margin: 0; padding-left: 18px; }
.row3 { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 8px; }
details.plan { background: var(--card); border: 1px solid var(--line); border-left: 4px solid var(--both); border-radius: 10px; margin-bottom: 12px; }
details.plan > summary { cursor: pointer; padding: 10px 14px; font-weight: 700; color: var(--both); }
details.plan > summary .mut { font-weight: 400; font-size: 12px; margin-left: 8px; }
.planbody { padding: 0 14px 12px; }
.plant { width: 100%; border-collapse: collapse; }
.plant th { font-size: 11px; text-transform: uppercase; color: var(--mut); text-align: left; padding: 4px 6px; }
.plant td { padding: 4px 6px; border-top: 1px solid var(--line); vertical-align: middle; }
.plant td.k { font-weight: 600; white-space: nowrap; }
.plant td input[type=text], .plant td input:not([type]) { width: 100%; }
.plant label { display: inline-flex; align-items: center; margin: 0 8px 0 0; font-size: 14px; color: var(--fg); white-space: nowrap; }
.svc { display: flex; flex-wrap: wrap; gap: 4px 6px; align-items: center; }
.rg { display: inline-flex; align-items: center; gap: 4px; white-space: nowrap; }
.planbar { margin: 8px 0 0; font-size: 12px; display: flex; gap: 12px; align-items: center; }
.hf { display: flex; align-items: center; background: var(--bg); border: 1px solid var(--line); border-radius: 6px; overflow: hidden; }
.hf:focus-within { outline: 2px solid var(--p); outline-offset: -1px; }
.hf .pre, .hf .suf { color: var(--mut); font: 12px ui-monospace, monospace; white-space: nowrap; }
.hf .pre { padding-left: 7px; }
.hf .suf { padding-right: 7px; }
.card .hf input, .plant .hf input { border: 0; outline: 0; background: transparent; flex: 1; min-width: 2ch; width: 4ch; margin: 0; padding: 5px 2px; }
.plant .hf { width: 8.5em; }
.pv { position: sticky; top: 12px; max-height: calc(100vh - 24px); overflow: auto; }
.nics { width: 100%; border-collapse: collapse; }
.nics th, .nics td { text-align: left; padding: 3px 6px; border-bottom: 1px solid var(--line); font-size: 13px; }
.jsonly { display: none; }
.js .jsonly { display: inline-block; }
.js .zone.off { display: none; }
.plant select { max-width: 8em; }
label.inl { display: inline-flex; gap: 6px; align-items: center; margin: 0; }
/* pair mode (R-WEB-22): this node blue, the peer amber, the shared values purple */
:root { --a: #2557c7; --b: #c26a00; }
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) { --a: #7fa6ff; --b: #ffb454; } }
.nodes { display: grid; grid-template-columns: minmax(0, 1fr); gap: 12px; margin-bottom: 12px; }
.nodes.two { grid-template-columns: repeat(2, minmax(0, 1fr)); }
.col { --c: var(--a); display: flex; flex-direction: column; gap: 12px; }
.col.b { --c: var(--b); }
.col .grid { grid-template-columns: minmax(0, 1fr); margin: 0; }
.nodes:not(.two) .col .grid { grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); }
.nodes.two .card { border-left: 4px solid var(--c); }
.nodehead { padding: 6px 12px; border-radius: 8px; font-weight: 700; color: var(--c); background: color-mix(in srgb, var(--c) 14%, transparent); display: flex; justify-content: space-between; gap: 8px; }
.nodehead .mut { font-weight: 400; font-size: 12px; }
.pairbar { display: flex; gap: 12px; align-items: center; justify-content: space-between; background: var(--card); border: 1px solid var(--line); border-left: 4px solid var(--both); border-radius: 10px; padding: 8px 14px; margin-bottom: 12px; font-size: 13px; }
.stdalone.off { opacity: .45; cursor: not-allowed; } .stdalone.off input { cursor: not-allowed; }   /* R-WEB-31: greyed out, not hidden */
.ycap { font-size: 11px; font-weight: 700; margin: 0 0 2px; }
.ycap.a { color: var(--a); } .ycap.b { color: var(--b); }
pre.ya { border-left: 4px solid var(--a); } pre.yb { border-left: 4px solid var(--b); }
label.peer { display: block; padding: 8px; border: 1px solid var(--line); border-radius: 8px; margin: 6px 0; color: var(--fg); font-size: 14px; }
.code { font-size: 1.1rem; letter-spacing: .1em; }
/* IPv6 (R-WEB-18): hidden when off; the per-row ticks only when choosing; the WAN's controls only for a standalone box */
form:has(#v6mode option[value=off]:checked) .v6row { display: none; }
form:not(:has(#v6mode option[value=choose]:checked)) .v6pick { display: none; }
form:not(:has(#t-standalone:checked)) .v6wan { display: none; }
form:has(#t-standalone:checked) .v6pairnote { display: none; }
form:not(:has(select[name=wan_v6_mode] option[value=static]:checked)) .v6static { display: none; }
/* what each shape shows: no script needed (the form is posted again on every check) */
form:has(#t-standalone:checked) .haonly { display: none; }
form:not(:has(#t-vip:checked)) .viponly { display: none; }
form:not(:has(#t-shared:checked)) .sharedonly { display: none; }
form:has(#t-shared:checked) .staticonly, form:has(#wm-dhcp:checked) .staticonly { display: none; }
form:not(:has(input[name=dhcp]:checked)) .rg-lan .rg { opacity: .35; }
@media (max-width: 1100px) { .layout { grid-template-columns: minmax(0, 1fr); } .pv { position: static; max-height: none; } }
`
