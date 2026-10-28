// SPDX-License-Identifier: GPL-2.0-only

package dhcp

import "strings"

func lower(s string) string       { return strings.ToLower(s) }
func contains(s, sub string) bool { return strings.Contains(s, sub) }
