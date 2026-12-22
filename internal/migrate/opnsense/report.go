// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"fmt"
	"strings"
)

// Level says what the migrator did with an item of the export.
type Level string

const (
	Mapped   Level = "mapped"   // written to gateway.yml
	Review   Level = "review"   // written, or needs a value only the admin has: check it
	Unmapped Level = "unmapped" // not written: no dmzd equivalent, or no exact one (R-MIG-4)
	Off      Level = "off"      // not written because the export does not use it: disabled or empty there, nothing to redo (R-MIG-24)
)

// Item is one line of the report.
type Item struct {
	Level Level
	Area  string
	Text  string
}

// Report is what the migration did, in order.
type Report struct {
	Source string
	// Product is the product the export came from: "OPNsense" or "pfSense" (the root element).
	Product string
	Items   []Item
	// Errors are the validator's errors for the written gateway.yml (empty: it validates).
	Errors []string
}

func (r *Report) add(l Level, area, format string, a ...any) {
	r.Items = append(r.Items, Item{l, area, fmt.Sprintf(format, a...)})
}

// Count is the number of items at a level.
func (r *Report) Count(l Level) int {
	n := 0
	for _, it := range r.Items {
		if it.Level == l {
			n++
		}
	}
	return n
}

// Markdown renders the report: what needs a decision first, then what was not migrated, then what was mapped.
func (r *Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s migration report\n\nSource: `%s`. Secrets (passwords, keys, certificates) are never copied (R-MIG-2).\n\n", r.product(), r.Source)
	fmt.Fprintf(&b, "%d to review, %d not migrated, %d mapped.", r.Count(Review), r.Count(Unmapped), r.Count(Mapped))
	if n := r.Count(Off); n > 0 { // R-MIG-24
		fmt.Fprintf(&b, " %d off or empty in the export.", n)
	}
	b.WriteString("\n\n")
	if len(r.Errors) == 0 {
		b.WriteString("The written `gateway.yml` passes `dmzctl validate`.\n\n")
	} else {
		fmt.Fprintf(&b, "The written `gateway.yml` does **not** validate yet (%d errors; expected until the placeholders are filled):\n\n", len(r.Errors))
		for _, e := range r.Errors {
			fmt.Fprintf(&b, "- `%s`\n", e)
		}
		b.WriteString("\n")
	}
	for _, sec := range []struct {
		l     Level
		title string
	}{{Review, "To review or fill in"}, {Unmapped, "Not migrated"}, {Mapped, "Mapped"}, {Off, "Off or empty in the export (nothing to carry over)"}} {
		if sec.l == Off && r.Count(Off) == 0 {
			continue
		}
		fmt.Fprintf(&b, "## %s\n\n", sec.title)
		n := 0
		for _, it := range r.Items {
			if it.Level == sec.l {
				head, rest, _ := strings.Cut(it.Text, "\n")
				fmt.Fprintf(&b, "- **%s**: %s\n", it.Area, head)
				for _, l := range strings.Split(rest, "\n") {
					if l != "" {
						fmt.Fprintf(&b, "  - %s\n", l)
					}
				}
				n++
			}
		}
		if n == 0 {
			b.WriteString("Nothing.\n")
		}
		b.WriteString("\n")
	}
	return b.String()
}

func (r *Report) product() string {
	if r.Product == "" {
		return "OPNsense"
	}
	return r.Product
}
