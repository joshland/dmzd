// SPDX-License-Identifier: GPL-2.0-only

package webbs

// The pages are plain HTML with no script (CSP default-src 'none'). Every value is escaped by html/template.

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
<h2>Gateway</h2>
<p class="mut">Standalone node. The shared-HA and VIP-HA shapes are not in this build: the HA secrets and the pairing stay with <code>dmzctl bootstrap</code>.</p>
<form method="post" action="/draft">
<fieldset><legend>Name</legend>
<label>Hostname <input name="hostname" value="{{.F.Hostname}}" required maxlength="63"></label>
</fieldset>
<fieldset><legend>WAN</legend>
<label>Interface name <input name="wan_name" value="{{.F.WANName}}" required></label>
<label>MAC address <input name="wan_mac" value="{{.F.WANMAC}}" placeholder="aa:bb:cc:dd:ee:01" required size="18"></label>
<label>Address <input name="wan_address" value="{{.F.WANAddress}}" placeholder="dhcp or 203.0.113.2/29" required></label>
<label>Gateway <input name="wan_gateway" value="{{.F.WANGateway}}" placeholder="203.0.113.1 (not needed for dhcp)"></label>
<label>DNS servers <input name="wan_dns" value="{{range $i, $d := .F.WANDNS}}{{if $i}}, {{end}}{{$d}}{{end}}" placeholder="9.9.9.9, 149.112.112.112"></label>
</fieldset>
<fieldset><legend>LAN</legend>
<label>Interface name <input name="lan_name" value="{{.F.LANName}}" required></label>
<label>MAC address <input name="lan_mac" value="{{.F.LANMAC}}" placeholder="aa:bb:cc:dd:ee:02" required size="18"></label>
<label>Address <input name="lan_address" value="{{.F.LANAddress}}" placeholder="10.10.0.1/24" required></label>
<label><input type="checkbox" name="dhcp" {{if .F.DHCP}}checked{{end}}> DHCP server</label>
<label>DHCP from <input name="dhcp_from" value="{{.F.DHCPFrom}}" size="14"></label>
<label>DHCP to <input name="dhcp_to" value="{{.F.DHCPTo}}" size="14"></label>
<label><input type="checkbox" name="lan_dns" {{if .F.LANDNS}}checked{{end}}> DNS resolver</label>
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
<input type="hidden" name="hostname" value="{{.F.Hostname}}">
<input type="hidden" name="wan_name" value="{{.F.WANName}}">
<input type="hidden" name="wan_mac" value="{{.F.WANMAC}}">
<input type="hidden" name="wan_address" value="{{.F.WANAddress}}">
<input type="hidden" name="wan_gateway" value="{{.F.WANGateway}}">
<input type="hidden" name="wan_dns" value="{{range $i, $d := .F.WANDNS}}{{if $i}}, {{end}}{{$d}}{{end}}">
<input type="hidden" name="lan_name" value="{{.F.LANName}}">
<input type="hidden" name="lan_mac" value="{{.F.LANMAC}}">
<input type="hidden" name="lan_address" value="{{.F.LANAddress}}">
{{if .F.DHCP}}<input type="hidden" name="dhcp" value="on">{{end}}
<input type="hidden" name="dhcp_from" value="{{.F.DHCPFrom}}">
<input type="hidden" name="dhcp_to" value="{{.F.DHCPTo}}">
{{if .F.LANDNS}}<input type="hidden" name="lan_dns" value="on">{{end}}
<button type="submit" class="p">Save gateway.yml</button>
</form>
</section>
{{end}}
{{template "foot"}}{{end}}

{{define "saved"}}{{template "head"}}
<section>
<h2>Saved</h2>
<p>The draft is at <code>{{.Saved}}</code>.</p>
<p>Back on the console, confirm whether to install it. Then close this page.</p>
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
