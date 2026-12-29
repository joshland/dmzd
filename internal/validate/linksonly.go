// SPDX-License-Identifier: GPL-2.0-only

package validate

// LinksOnly is R-CLI-120 (Q-CLI-28): the check of a node.yml that declares links and no role yet (no wan, lan, ha, interfaces or uplinks), so that
// `dmzctl links apply` can write the link devices before the rest of the configuration exists. The hostname is checked when it is there; the links
// with the rules of R-LINK (checkLinks), nothing else. A document with a role is checked by Validate, whole.
func LinksOnly(doc any) (errs []string) {
	defer func() {
		if p := recover(); p != nil {
			errs = append(errs, "config: unsupported value")
		}
	}()
	cfg, ok := doc.(dict)
	if !ok {
		return []string{"node.yml must be a YAML mapping"}
	}
	if errs := checkText(doc); len(errs) > 0 {
		return errs
	}
	r := &run{cfg: cfg}
	if h := get(cfg, "hostname"); h != nil && (!matchStr(reFullHostname, h) || len(pystr(h)) > 63) {
		r.err("hostname", "lowercase letters/digits/hyphens")
	}
	r.checkLinks(get(cfg, "links"))
	return r.errs
}
