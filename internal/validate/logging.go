// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"regexp"
	"strings"
)

var (
	logTenant   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,150}$`)
	logLabelKey = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)
	logLabelVal = regexp.MustCompile(`^[A-Za-z0-9_.:/@+-]{1,128}$`)
)

// LoggingStorage are the values of logging.storage (Q-LOG-4).
var LoggingStorage = []string{"auto", "ssd", "hdd", "flash"}

// checkLogging validates the optional `logging` section (R-LOG-13, Q-LOG-4, Q-LOG-5): ship.loki {url, credentials_file, tenant, labels, buffer_mb},
// journal.ram (a boolean) and storage (auto, ssd, hdd or flash). An unknown key under logging is refused. The credentials file is a path only; it is
// never opened here.
func (r *run) checkLogging() {
	lg := r.section("logging", get(r.cfg, "logging"))
	r.unknown("logging", lg, []string{"ship", "journal", "storage"})
	if has(lg, "storage") && !isStr(get(lg, "storage"), LoggingStorage...) {
		r.err("logging.storage", "must be one of "+strings.Join(LoggingStorage, ", "))
	}
	if has(lg, "journal") {
		j := r.sectionMap("logging.journal", get(lg, "journal"))
		r.unknown("logging.journal", j, []string{"ram"})
		if has(j, "ram") && !isBool(get(j, "ram")) {
			r.err("logging.journal.ram", "must be true or false")
		}
	}
	if !has(lg, "ship") {
		return
	}
	sh := r.sectionMap("logging.ship", get(lg, "ship"))
	r.unknown("logging.ship", sh, []string{"loki"})
	if !has(sh, "loki") {
		return
	}
	lk := r.sectionMap("logging.ship.loki", get(sh, "loki"))
	r.unknown("logging.ship.loki", lk, []string{"url", "credentials_file", "tenant", "labels", "buffer_mb"})
	u, isS := get(lk, "url").(string)
	if !isS || !(strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://")) || len(u) < 9 || strings.ContainsAny(u, "\"\\\n\r \t") {
		r.err("logging.ship.loki.url", "required: an http:// or https:// URL")
	} else if strings.ContainsRune(u, '$') || strings.Contains(u, "SECRET[") { // R-SEC-57: Vector expands ${VAR}, $VAR and SECRET[..] in its config text
		r.err("logging.ship.loki.url", "may not contain $ or SECRET[ (the log shipper would expand them)")
	}
	if has(lk, "credentials_file") {
		c, ok := get(lk, "credentials_file").(string)
		if !ok || !strings.HasPrefix(c, "/") || strings.ContainsAny(c, "\"\\\n\r") {
			r.err("logging.ship.loki.credentials_file", "must be an absolute path")
		}
	}
	if has(lk, "tenant") {
		t, ok := get(lk, "tenant").(string)
		if !ok || !logTenant.MatchString(t) {
			r.err("logging.ship.loki.tenant", "must be 1 to 150 characters of [A-Za-z0-9_.-]")
		}
	}
	if has(lk, "labels") {
		l, ok := get(lk, "labels").(dict)
		if !ok {
			r.err("logging.ship.loki.labels", "must be a mapping of label name to value")
		} else {
			for _, k := range l.Keys() {
				ks, _ := k.(string)
				if !logLabelKey.MatchString(ks) || ks == "node" || ks == "unit" || ks == "tag" {
					r.err("logging.ship.loki.labels."+pystr(k), "label name must match [a-z_][a-z0-9_]* and not be node, unit or tag")
					continue
				}
				if v, ok := get(l, ks).(string); !ok || !logLabelVal.MatchString(v) {
					r.err("logging.ship.loki.labels."+ks, "value must be 1 to 128 characters of [A-Za-z0-9_.:/@+-]")
				}
			}
		}
	}
	if has(lk, "buffer_mb") {
		if b := get(lk, "buffer_mb"); !intIn(b, 0, 0) && !intIn(b, 256, 4096) {
			r.err("logging.ship.loki.buffer_mb", "must be 0 (memory buffer) or 256 to 4096")
		}
	}
}

// sectionMap is section for a nested key with no key set of its own: it reports a non-mapping and returns an empty dict.
func (r *run) sectionMap(path string, v any) dict {
	if v == nil {
		return emptyDict
	}
	d, ok := v.(dict)
	if !ok {
		r.err(path, "must be a mapping")
		return emptyDict
	}
	return d
}
