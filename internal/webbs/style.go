// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	_ "embed"
	"strings"
)

// The look of every page is the dmzd design system: its tokens and components (dmzd-design/tokens.css and dmzd-design/components/bundle.css, copied
// here unchanged as ui/tokens.css and ui/dmzd-ui.css), then the webbs layer (styleCSS, editCSS, flowCSS), which styles the pages' own classes from the
// design's tokens only. It is one sheet from this origin, so the CSP of R-WEB-16 (style-src 'self') is unchanged and the pages keep no inline style
// (R-WEB-17). The design's fonts (Saira, Barlow, JetBrains Mono) are the API page's bundled files (R-API-35), served at /fonts/ from this origin
// (CSP font-src 'self'), so the pages have them with no internet; the design files here and there are the same bytes.

//go:embed ui/tokens.css
var tokensCSS string

//go:embed ui/dmzd-ui.css
var dzCSS string

var styleSheet = tokensCSS + nightWhenDark(tokensCSS) + dzCSS + styleCSS + editCSS + flowCSS + featureCSS

// nightWhenDark repeats the design's Night values for a browser that prefers a dark scheme, unless the page names Ice: the pages carry no script to
// set data-theme, and the old sheet followed the system's choice too.
func nightWhenDark(tokens string) string {
	const sel = `[data-theme="night"] {`
	i := strings.Index(tokens, sel)
	if i < 0 {
		return ""
	}
	body := tokens[i+len(sel):]
	j := strings.Index(body, "}")
	if j < 0 {
		return ""
	}
	return "\n@media (prefers-color-scheme: dark) { :root:not([data-theme=\"ice\"]) { color-scheme: dark;" + body[:j] + "} }\n"
}
