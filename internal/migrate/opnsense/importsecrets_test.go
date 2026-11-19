// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// R-MIG-2 exception (Q-WEB-4): without ImportSecrets the converter returns no secret.
func TestConvert_RMIG2_ImportSecretsOffReturnsNothing(t *testing.T) {
	if res := heConvert(t, heMACs); len(res.Secrets) != 0 {
		t.Errorf("secrets without the option: %v", res.Secrets)
	}
}

// R-MIG-2 exception (Q-WEB-4): with ImportSecrets the value is in Result.Secrets and in no other output (YAML, report, overview, JSON of the
// result, any fmt verb of the Secret).
func TestConvert_RMIG2_ImportSecretsValueIsInNoOutput(t *testing.T) {
	opt := heMACs
	opt.ImportSecrets = true
	res := heConvert(t, opt)
	if len(res.Secrets) != 1 || res.Secrets[0].Path != "/etc/dmz/he/update.secret" || string(res.Secrets[0].Value()) != fakePassword {
		t.Fatalf("secrets = %v", res.Secrets)
	}
	ov, _ := json.Marshal(res.Overview)
	rj, _ := json.Marshal(res)
	all := res.YAML + res.Report.Markdown() + heReport(res) + string(ov) + string(rj) +
		fmt.Sprintf("%v %+v %#v %s %q", res.Secrets, res.Secrets, res.Secrets, res.Secrets[0], res.Secrets[0])
	for _, s := range []string{fakePassword, "bm90LWEtcmVhbC1zZWNyZXQ="} {
		if strings.Contains(all, s) {
			t.Errorf("the password %q reached an output", s)
		}
	}
	if !strings.Contains(heReport(res), "--import-secrets") {
		t.Error("the report does not say the secret was imported")
	}
}

// R-MIG-2 exception: a password that cannot be read is said in the report, with no value, and nothing is returned.
func TestConvert_RMIG2_ImportSecretsUnmappedIsReported(t *testing.T) {
	opt := heMACs
	opt.ImportSecrets = true
	res := heConvert(t, opt, [2]string{"<service>he-net-tunnel</service>", "<service>aws</service>"}, [2]string{"<type>he-net-tunnelbroker</type>", "<type>route53</type>"})
	if len(res.Secrets) != 0 || !strings.Contains(heReport(res), "could not be read") {
		t.Errorf("secrets %v\n%s", res.Secrets, heReport(res))
	}
}
