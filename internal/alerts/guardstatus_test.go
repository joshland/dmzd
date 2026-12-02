// SPDX-License-Identifier: GPL-2.0-only

package alerts

import "testing"

func TestGuardConds_RSW29_RHA41_FromTheGuardStatus(t *testing.T) {
	cases := []struct {
		name, doc string
		want      []string
	}{
		{"no witness, no links: nothing", `{"phase":"ready","vrrp":"MASTER","reason":"x"}`, nil},
		{"not JSON", `nope`, nil},
		{"witness operational", `{"phase":"ready","vrrp":"BACKUP","witness":{"state":"operational"}}`, nil},
		{"witness starting is not a failure", `{"phase":"ready","vrrp":"BACKUP","witness":{"state":"starting"}}`, nil},
		{"unreachable on the standby", `{"phase":"ready","vrrp":"BACKUP","witness":{"state":"unreachable","since_s":20}}`, []string{"AL-WIT-1", "AL-WIT-2"}},
		{"unreachable on the holder", `{"phase":"ready","vrrp":"MASTER","witness":{"state":"unreachable"}}`, []string{"AL-WIT-1"}},
		{"faulted with a cause", `{"phase":"ready","vrrp":"BACKUP","witness":{"state":"faulted","cause":"clock"}}`, []string{"AL-WIT-1"}},
		{"fenced", `{"phase":"fenced","reason":"witness and peer lost","vrrp":"BACKUP","witness":{"state":"unreachable"}}`, []string{"AL-WIT-1", "AL-WIT-2", "AL-WIT-5"}},
		{"gave the role up for a link", `{"phase":"yield","reason":"link failover: the wan link is down and the peer is fit","vrrp":"BACKUP"}`, []string{"AL-HA-19"}},
		{"two links down", `{"phase":"ready","vrrp":"MASTER","link_alarm":"two or more links are down (wan, ha): x"}`, []string{"AL-HA-24"}},
		{"the peer announced its stop", `{"phase":"ready","vrrp":"MASTER","peer_bye":{"role":"standby","why":"stop","age":3}}`, []string{"AL-HA-18"}},
		{"a null link alarm", `{"phase":"ready","vrrp":"MASTER","link_alarm":null}`, nil},
	}
	for _, c := range cases {
		var ids []string
		for _, k := range GuardConds([]byte(c.doc)) {
			ids = append(ids, k.ID)
		}
		if len(ids) != len(c.want) {
			t.Errorf("%s: %v, want %v", c.name, ids, c.want)
			continue
		}
		for i := range ids {
			if ids[i] != c.want[i] {
				t.Errorf("%s: %v, want %v", c.name, ids, c.want)
			}
		}
	}
}
