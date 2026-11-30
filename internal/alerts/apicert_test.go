// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"strings"
	"testing"
)

// TestAPICert_ALAPI1_RAPI20: AL-API-1 is raised on a node with the pair CA when its API certificate is not the CA's or has less than 14 days left
// (the renewal at 30 days failed), and when the pair CA has less than a year; a node without the CA exports no sample and raises nothing.
func TestAPICert_ALAPI1_RAPI20(t *testing.T) {
	day := 86400.0
	cases := []struct {
		name    string
		samples []string // name=value
		want    []string // subjects
	}{
		{"standalone: no samples", nil, nil},
		{"the CA's, 300 days left", []string{"dmz_api_cert_pair_ca=1", "dmz_api_cert_seconds_left=300", "dmz_pair_ca_seconds_left=3000"}, nil},
		{"renewal window, not yet late", []string{"dmz_api_cert_pair_ca=1", "dmz_api_cert_seconds_left=20", "dmz_pair_ca_seconds_left=3000"}, nil},
		{"renewal failed", []string{"dmz_api_cert_pair_ca=1", "dmz_api_cert_seconds_left=10", "dmz_pair_ca_seconds_left=3000"}, []string{"api certificate"}},
		{"not the CA's", []string{"dmz_api_cert_pair_ca=0", "dmz_api_cert_seconds_left=3000", "dmz_pair_ca_seconds_left=3000"}, []string{"api certificate"}},
		{"the CA ends within a year", []string{"dmz_api_cert_pair_ca=1", "dmz_api_cert_seconds_left=300", "dmz_pair_ca_seconds_left=200"}, []string{"pair CA"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := msnap()
			for _, s := range tc.samples {
				n, v, _ := strings.Cut(s, "=")
				f := 0.0
				switch v {
				case "1":
					f = 1
				case "0":
				default:
					var d float64
					for _, c := range v {
						d = d*10 + float64(c-'0')
					}
					f = d * day
				}
				snap.Samples = append(snap.Samples, smp(n, f))
			}
			got := APICert(snap, nil)
			if len(got) != len(tc.want) {
				t.Fatalf("got %+v, want %v", got, tc.want)
			}
			for i, c := range got {
				if c.ID != "AL-API-1" || c.Subject != tc.want[i] || c.Severity != "warning" {
					t.Errorf("cond %+v", c)
				}
			}
		})
	}
}
