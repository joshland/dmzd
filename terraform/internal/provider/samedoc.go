// SPDX-License-Identifier: GPL-2.0-only

package provider

import (
	"reflect"

	"gopkg.in/yaml.v3"
)

// sameDocument reports whether two YAML texts are the same document: the same data, whatever the layout, quoting, key order or comments. The box
// re-encodes what it saves once its configuration is the two files, node.yml and dmzd.yml (R-CFG-58, R-CFG-60), so the text Terraform sent (yamlencode)
// never comes back byte for byte; Read keeps the state's text while the box's document is the same, and a second plan shows no change (R-API-24, report-105).
func sameDocument(a, b string) bool {
	if a == b {
		return true
	}
	var x, y any
	if yaml.Unmarshal([]byte(a), &x) != nil || yaml.Unmarshal([]byte(b), &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}
