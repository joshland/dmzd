// SPDX-License-Identifier: GPL-2.0-only

//go:build js && wasm

// Command dmzd-migrate-wasm is the OPNsense migrator (internal/migrate/opnsense) compiled for the browser (Q-MIG-3, R-WEB): the admin's page
// calls dmzMigrate(xmlText, macs, node) on a file that never leaves the machine and gets back the gateway.yml text and the migration report.
// The same Convert that `dmzctl migrate opnsense` runs; it opens no file and reads no secret.
package main

import (
	"encoding/json"
	"syscall/js"

	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/opnsense"
)

// dmzMigrate(xml string, macs object, node string, names object) -> {yaml, report, errors, mapped, review, unmapped} or {error}.
func dmzMigrate(_ js.Value, args []js.Value) any {
	if len(args) < 1 {
		return map[string]any{"error": "dmzMigrate wants the config.xml text"}
	}
	opt := opnsense.Options{MACs: map[string]string{}, Source: "config.xml", Page: true}
	if len(args) > 1 && args[1].Type() == js.TypeObject {
		keys := js.Global().Get("Object").Call("keys", args[1])
		for i := 0; i < keys.Length(); i++ {
			k := keys.Index(i).String()
			opt.MACs[k] = args[1].Get(k).String()
		}
	}
	if len(args) > 2 && args[2].Type() == js.TypeString {
		opt.Node = args[2].String()
	}
	if len(args) > 3 && args[3].Type() == js.TypeObject { // R-MIG-13: the names the admin chose for the NICs (device -> Linux name)
		opt.Names = map[string]string{}
		keys := js.Global().Get("Object").Call("keys", args[3])
		for i := 0; i < keys.Length(); i++ {
			k := keys.Index(i).String()
			opt.Names[k] = args[3].Get(k).String()
		}
	}
	res, err := opnsense.Convert([]byte(args[0].String()), opt)
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	errs := make([]any, len(res.Report.Errors))
	for i, e := range res.Report.Errors {
		errs[i] = e
	}
	r := &res.Report
	ov, _ := json.Marshal(res.Overview)
	items, _ := json.Marshal(r.Items)
	return map[string]any{
		"overview": string(ov), "items": string(items),
		"yaml": res.YAML, "report": r.Markdown(), "errors": errs,
		"mapped": r.Count(opnsense.Mapped), "review": r.Count(opnsense.Review), "unmapped": r.Count(opnsense.Unmapped),
	}
}

func main() {
	js.Global().Set("dmzMigrate", js.FuncOf(dmzMigrate))
	select {} // stay alive for the calls
}
