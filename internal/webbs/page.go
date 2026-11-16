// SPDX-License-Identifier: GPL-2.0-only

package webbs

// The pages are plain HTML; the only script is the import page's (R-WEB-16, CSP script-src 'self'). Every value is escaped by html/template.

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

{{define "form"}}{{template "head"}}
<section>
<p class="mut">Coming from OPNsense? <a href="/import">Import its config</a> (converted in your browser, never uploaded).</p>
<h2>Interfaces</h2>
{{if .NICs}}
<table class="nics"><thead><tr><th>Name</th><th>MAC</th><th>Link</th></tr></thead><tbody>
{{range .NICs}}<tr><td>{{.Name}}</td><td><code>{{.MAC}}</code></td><td>{{if .Carrier}}<span class="ok">link up</span>{{else}}<span class="mut">no link</span>{{end}}</td></tr>
{{end}}</tbody></table>
<p class="mut">Choose each NIC below by its MAC. A NIC with no link has its cable out or its port down; the draft is still valid.</p>
{{else}}
<p class="bad">No physical interface is listed. Type each MAC address in the fields below.</p>
{{end}}
</section>

<section>
<h2>Shape</h2>
<form method="post" action="/draft">
<fieldset><legend>This node</legend>
<label><input type="radio" name="topology" value="standalone" {{if eq .F.Topology "standalone"}}checked{{end}}> Standalone (one firewall)</label>
<label><input type="radio" name="topology" value="vip-ha" {{if eq .F.Topology "vip-ha"}}checked{{end}}> High availability, static VIP (two firewalls, static WAN)</label>
<label><input type="radio" name="topology" value="shared-ha" {{if eq .F.Topology "shared-ha"}}checked{{end}}> High availability, shared WAN (two firewalls, one DHCP WAN address)</label>
</fieldset>
<fieldset><legend>Name</legend>
<label>Hostname <input name="hostname" value="{{.F.Hostname}}" required maxlength="63"></label>
</fieldset>
<fieldset><legend>WAN</legend>
<label>Interface name <input name="wan_name" value="{{.F.WANName}}" required></label>
<label>NIC {{if .NICs}}<select name="wan_mac" required>{{template "nicopts" (nicArgs $.NICs .F.WANMAC)}}</select>{{else}}<input name="wan_mac" value="{{.F.WANMAC}}" placeholder="aa:bb:cc:dd:ee:01" required size="18">{{end}}</label>
<label>Second NIC, for a redundant bond (active-backup, optional) {{if .NICs}}<select name="wan_mac2"><option value="">none (one NIC)</option>{{template "nicopts" (nicArgs $.NICs .F.WANMAC2)}}</select>{{else}}<input name="wan_mac2" value="{{.F.WANMAC2}}" size="18">{{end}}</label>
<label>Address <input name="wan_address" value="{{.F.WANAddress}}" placeholder="dhcp or 203.0.113.2/29" required></label>
<label>Gateway <input name="wan_gateway" value="{{.F.WANGateway}}" placeholder="203.0.113.1 (not needed for dhcp)"></label>
<label>DNS servers <input name="wan_dns" value="{{range $i, $d := .F.WANDNS}}{{if $i}}, {{end}}{{$d}}{{end}}" placeholder="9.9.9.9, 149.112.112.112"></label>
</fieldset>
<fieldset><legend>LAN</legend>
<label>Interface name <input name="lan_name" value="{{.F.LANName}}" required></label>
<label>NIC {{if .NICs}}<select name="lan_mac" required>{{template "nicopts" (nicArgs $.NICs .F.LANMAC)}}</select>{{else}}<input name="lan_mac" value="{{.F.LANMAC}}" placeholder="aa:bb:cc:dd:ee:02" required size="18">{{end}}</label>
<label>Second NIC, for a redundant bond (active-backup, optional) {{if .NICs}}<select name="lan_mac2"><option value="">none (one NIC)</option>{{template "nicopts" (nicArgs $.NICs .F.LANMAC2)}}</select>{{else}}<input name="lan_mac2" value="{{.F.LANMAC2}}" size="18">{{end}}</label>
<label>VLAN id on the LAN trunk (0 = untagged) <input name="lan_vlan" value="{{.F.LANVLAN}}" size="4"></label>
<label>This node's address <input name="lan_address" value="{{.F.LANAddress}}" placeholder="10.10.0.1/24" required></label>
<label><input type="checkbox" name="dhcp" {{if .F.DHCP}}checked{{end}}> DHCP server</label>
<label>DHCP from <input name="dhcp_from" value="{{.F.DHCPFrom}}" size="14"></label>
<label>DHCP to <input name="dhcp_to" value="{{.F.DHCPTo}}" size="14"></label>
<label><input type="checkbox" name="lan_dns" {{if .F.LANDNS}}checked{{end}}> DNS resolver</label>
</fieldset>
{{range .Zones}}<fieldset><legend>Extra zone {{.N}} (optional, isolated by default)</legend>
<label>Name <input name="zone{{.N}}_name" value="{{.Z.Name}}"></label>
<label>NIC {{if $.NICs}}<select name="zone{{.N}}_nic"><option value="">none</option>{{template "nicopts" (nicArgs $.NICs .Z.MAC)}}</select>{{else}}<input name="zone{{.N}}_nic" value="{{.Z.MAC}}" size="18">{{end}}</label>
<label>VLAN id on the LAN trunk (instead of a NIC; 0 = none) <input name="zone{{.N}}_vlan" value="{{if .Z.VLAN}}{{.Z.VLAN}}{{end}}" size="4"></label>
<label>Address <input name="zone{{.N}}_address" value="{{.Z.Address}}" placeholder="10.30.0.1/24"></label>
<label><input type="checkbox" name="zone{{.N}}_dhcp" {{if .Z.DHCP}}checked{{end}}> DHCP server</label>
<label>DHCP from <input name="zone{{.N}}_dhcp_from" value="{{.Z.DHCPFrom}}" size="14"></label>
<label>DHCP to <input name="zone{{.N}}_dhcp_to" value="{{.Z.DHCPTo}}" size="14"></label>
<label><input type="checkbox" name="zone{{.N}}_dns" {{if .Z.DNS}}checked{{end}}> DNS resolver</label>
<label><input type="checkbox" name="zone{{.N}}_towan" {{if .Z.ToWAN}}checked{{end}}> May reach the internet</label>
</fieldset>
{{end}}
<fieldset><legend>High availability (a pair only)</legend>
<p class="mut">The VRRP password and the sync key are made by <code>dmzctl bootstrap</code>, not here. The shared addresses are the same on both nodes; your own addresses are not.</p>
<label>This node's role <select name="role"><option value="primary" {{if eq .F.Role "primary"}}selected{{end}}>primary</option><option value="secondary" {{if eq .F.Role "secondary"}}selected{{end}}>secondary</option></select></label>
<label>HA link NIC {{if .NICs}}<select name="ha_mac">{{template "nicopts" (nicArgs $.NICs .F.HAMAC)}}</select>{{else}}<input name="ha_mac" value="{{.F.HAMAC}}" placeholder="aa:bb:cc:dd:ee:03" size="18">{{end}}</label>
<label>HA link name <input name="ha_name" value="{{.F.HAName}}"></label>
<label>This node's HA address <input name="ha_address" value="{{.F.HAAddr}}" placeholder="192.168.255.1/30"></label>
<label>The other node's HA address <input name="ha_peer" value="{{.F.HAPeer}}" placeholder="192.168.255.2"></label>
<label>Shared WAN address (static VIP only) <input name="vip_wan" value="{{.F.VIPWAN}}" placeholder="203.0.113.3/29"></label>
<label>Shared LAN gateway <input name="vip_lan" value="{{.F.VIPLAN}}" placeholder="10.10.0.254/24"></label>
<label>VRRP id <input name="vrid" value="{{.F.VRID}}" size="4"></label>
<label>The other node's own LAN address (shared WAN only) <input name="peer_lan" value="{{.F.PeerLAN}}" placeholder="10.10.0.3"></label>
<label>Witness on the LAN, optional (shared WAN only) <input name="witness" value="{{.F.Witness}}" placeholder="10.10.0.5"></label>
</fieldset>
<div class="row"><button type="submit">Check the draft</button></div>
</form>
</section>

{{if .Messages}}
<section class="bad"><h2>Not valid yet</h2><ul>{{range .Messages}}<li>{{.}}</li>{{end}}</ul></section>
{{end}}

{{if .Valid}}
<section>
<h2>Draft</h2>
<pre>{{.YAML}}</pre>
<form method="post" action="/save">
{{range .Hidden}}<input type="hidden" name="{{.K}}" value="{{.V}}">
{{end}}<button type="submit" class="p">Save gateway.yml</button>
</form>
</section>
{{end}}
{{template "foot"}}{{end}}

{{define "nicopts"}}{{range .NICs}}<option value="{{.MAC}}" {{if eq .MAC $.Cur}}selected{{end}}>{{.Name}} · {{.MAC}} · {{if .Carrier}}link up{{else}}no link{{end}}</option>{{end}}{{end}}

{{define "saved"}}{{template "head"}}
<section>
<h2>Saved</h2>
<p>The draft is at <code>{{.Saved}}</code>.</p>
<p>Back on the console, confirm whether to install it. Then close this page.</p>
{{if ne .F.Topology "standalone"}}<p>This is one node of a pair. Write the same shared addresses on the other node (run this on it, with its own addresses), then pair the two with <code>dmzctl bootstrap</code> (docs/HA-SETUP.md).</p>{{end}}
</section>
{{template "foot"}}{{end}}
`

const styleCSS = `
:root { color-scheme: light dark; --fg: #1d1f21; --bg: #fafafa; --mut: #666; --bad: #b00020; --p: #1f5fbf; }
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) { --fg: #e8e8e8; --bg: #161718; --mut: #9a9a9a; --bad: #ff6b7a; --p: #7fb0ff; } }
body { font: 16px/1.45 system-ui, sans-serif; color: var(--fg); background: var(--bg); margin: 0; padding: 16px; }
main, header { max-width: 42rem; margin: 0 auto; }
h1 { font-size: 1.4rem; margin: .5rem 0; }
h2 { font-size: 1.1rem; }
fieldset { border: 1px solid var(--mut); border-radius: 6px; margin: 12px 0; padding: 8px 12px; }
legend { padding: 0 4px; }
label { display: block; margin: 6px 0; }
input { font: inherit; padding: 4px 6px; max-width: 100%; box-sizing: border-box; }
input[type=checkbox] { margin-right: 6px; }
button { font: inherit; padding: 6px 14px; border-radius: 6px; border: 1px solid var(--mut); background: transparent; color: var(--fg); cursor: pointer; }
button.p { border-color: var(--p); color: var(--p); }
pre { overflow-x: auto; background: rgba(127,127,127,.12); padding: 10px; border-radius: 6px; }
.mut { color: var(--mut); }
.bad { color: var(--bad); }
.row { margin-top: 10px; }
`
