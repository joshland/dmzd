// SPDX-License-Identifier: GPL-2.0-only

package ddns

import (
	"context"
	"net"
	"sort"
)

func lookupIPv4(ctx context.Context, name string) ([]string, error) {
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", name)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	sort.Strings(out)
	return out, nil
}
