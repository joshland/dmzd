// SPDX-License-Identifier: GPL-2.0-only

package boothealth

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/alerts"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

func start(u string, a, b float64) []Entry {
	return []Entry{{MessageID: msgStarting, Unit: u, Mono: a}, {MessageID: msgStarted, Unit: u, Mono: b}}
}

func reached(u string, t float64) Entry { return Entry{MessageID: msgStarted, Unit: u, Mono: t} }

func finished(kernel, userspace float64) Entry {
	return Entry{MessageID: msgFinished, Mono: kernel + userspace,
		Message: "Startup finished in " + ftoa(kernel) + "s (kernel) + " + ftoa(userspace) + "s (userspace) = " + ftoa(kernel+userspace) + "s."}
}

func ftoa(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

func kmsg(t float64, msg string) Entry { return Entry{Transport: "kernel", Mono: t, Message: msg} }

// boot is a boot like run 974's sa-b: kernel 2 s, networkd starts at 33.4 s of userspace, online 1.3 s later; ldconfig 8 s before networkd.
func boot(extra ...Entry) []Entry {
	var es []Entry
	es = append(es, start("ldconfig.service", 10, 18)...)
	es = append(es, start("systemd-nsresourced.service", 4, 7)...)
	es = append(es, start("boot.mount", 3, 3.2)...)
	es = append(es, start(networkd, 35.4, 35.6)...)
	es = append(es, reached("network-online.target", 36.7))
	es = append(es, start("dmzd.service", 37, 37.5)...)
	es = append(es, finished(2, 40))
	return append(es, extra...)
}

func ids(r *Report) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.ID+"("+f.Subject+")")
	}
	return out
}

// R-ALERT-9 (Q-ALERT-2): the stages are read from systemd's records, with online and pre-networkd measured as the owner decided (from networkd's start),
// and each AL-BOOT finding fires on its condition and only on it.
func TestAnalyse_RALERT9_FindingsAndStages(t *testing.T) {
	cases := []struct {
		name string
		in   Input
		want []string
	}{
		{"run 974 boot: only the long time before networkd (info)", Input{Boot: boot(), Virt: "kvm"}, []string{"AL-BOOT-6(boot)"}},
		{"a quick boot has no findings", Input{Boot: func() []Entry {
			var es []Entry
			es = append(es, start(networkd, 5, 5.2)...)
			es = append(es, reached("network-online.target", 6), finished(2, 8))
			return es
		}(), Virt: "none"}, nil},
		{"online 20 s after networkd", Input{Boot: append(boot()[:8], reached("network-online.target", 56), finished(2, 60))}, []string{"AL-BOOT-1(boot)", "AL-BOOT-6(boot)"}},
		{"a kernel stall", Input{Boot: boot(kmsg(20, "clocksource: Watchdog remote CPU 1 read timed out")), Virt: "kvm"}, []string{"AL-BOOT-2(boot)", "AL-BOOT-6(boot)"}},
		{"a stall text from a program is not the kernel's", Input{Boot: boot(Entry{Ident: "rig-sysd", Message: "clocksource: Watchdog remote CPU 1 read timed out"})}, []string{"AL-BOOT-6(boot)"}},
		{"journald's slow flush", Input{Boot: boot(Entry{Ident: "systemd-journald", Message: "Time spent on flushing to /var/log/journal/abc is 5.412s for 1301 entries."})}, []string{"AL-BOOT-3(boot)", "AL-BOOT-6(boot)"}},
		{"a quick flush is not slow storage", Input{Boot: boot(Entry{Ident: "systemd-journald", Message: "Time spent on flushing to /var/log/journal/abc is 120.5ms for 1301 entries."})}, []string{"AL-BOOT-6(boot)"}},
		{"a slow mount", Input{Boot: boot(start("var.mount", 20, 27)...)}, []string{"AL-BOOT-3(boot)", "AL-BOOT-6(boot)"}},
		{"a stack unit failed, and one timed out", Input{Boot: boot(Entry{MessageID: msgFailed, Unit: "kea-dhcp4.service", Mono: 38},
			Entry{Unit: "keepalived.service", Message: "keepalived.service: start operation timed out. Terminating.", Mono: 39},
			Entry{MessageID: msgFailed, Unit: "cups.service", Mono: 38})}, []string{"AL-BOOT-4(kea-dhcp4.service)", "AL-BOOT-4(keepalived.service)", "AL-BOOT-6(boot)"}},
		{"FAT not properly unmounted, not the boot partition", Input{Boot: boot(kmsg(3, "FAT-fs (vdb1): Volume was not properly unmounted. Some data may be corrupt. Please run fsck.")), BootParts: []string{"vda1"}}, []string{"AL-BOOT-5(boot)", "AL-BOOT-6(boot)"}},
		{"FAT not properly unmounted on the boot partition: a note (Q-ALERT-3)", Input{Boot: boot(kmsg(3, "FAT-fs (vda1): Volume was not properly unmounted. Some data may be corrupt. Please run fsck.")), BootParts: []string{"vda1"}}, []string{"AL-BOOT-6(boot)"}},
		{"journald's files from an unclean shutdown", Input{Boot: boot(Entry{Ident: "systemd-journald", Message: "File /var/log/journal/x/system.journal corrupted or uncleanly shut down, renaming and replacing."})}, []string{"AL-BOOT-5(boot)", "AL-BOOT-6(boot)"}},
		{"MASTER at shutdown without priority 0", Input{Boot: boot(), Keepalived: "(VI_1) Entering MASTER STATE\nStopping\n"}, []string{"AL-BOOT-5(boot)", "AL-BOOT-6(boot)"}},
		{"MASTER at shutdown with priority 0", Input{Boot: boot(), Keepalived: "(VI_1) Entering MASTER STATE\n(VI_1) sent 0 priority\nStopped\n"}, []string{"AL-BOOT-6(boot)"}},
		{"MASTER, and the stop never reached the disk: not judged", Input{Boot: boot(), Keepalived: "(VI_1) Entering MASTER STATE\n"}, []string{"AL-BOOT-6(boot)"}},
		{"the random seed is world readable", Input{Boot: boot(Entry{Ident: "bootctl", Message: "Random seed file '/boot/loader/random-seed' is world accessible, which is a security hole! ⚠️"})}, []string{"AL-BOOT-6(boot)", "AL-BOOT-7(boot)"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := Analyse(c.in)
			got := ids(r)
			if strings.Join(got, " ") != strings.Join(c.want, " ") {
				t.Fatalf("findings %v, want %v\n%+v", got, c.want, r.Findings)
			}
		})
	}
}

func TestAnalyse_RALERT9_StagesFromNetworkdStart(t *testing.T) {
	r := Analyse(Input{Boot: boot(), Virt: "kvm"})
	want := map[string]float64{"kernel": 2, "userspace": 40, "total": 42, "online": 34.7, "pre_networkd": 33.4, "online_after_networkd": 1.3}
	for k, v := range want {
		if got, ok := r.Stages[k]; !ok || got < v-0.01 || got > v+0.01 {
			t.Errorf("stage %s = %v (%v), want %v", k, got, ok, v)
		}
	}
	if !r.Finished || len(r.PreSlow) == 0 || r.PreSlow[0].Unit != "ldconfig.service" {
		t.Fatalf("finished %v, slowest before networkd %+v", r.Finished, r.PreSlow)
	}
	// the known notes (Q-ALERT-2 point 4): named in AL-BOOT-6's text, never an alert of their own
	f := r.Findings[0]
	if f.ID != PreNetworkd || f.Severity != "info" || !strings.Contains(f.Text, "ldconfig.service") || !strings.Contains(f.Text, "after an upgrade") || len(r.Notes) != 2 {
		t.Fatalf("AL-BOOT-6 %+v, notes %v", f, r.Notes)
	}
}

// Q-ALERT-3: the boot loader's partition says "not properly unmounted" after every clean reboot (runs 981, 983). That line is a note, in doctor and in
// AL-BOOT-6's text, never AL-BOOT-5; the same line for another FAT mount, or any other sign, still raises AL-BOOT-5.
func TestAnalyse_RALERT9_BootPartitionFATIsANote(t *testing.T) {
	fat := kmsg(3, "FAT-fs (sda1): Volume was not properly unmounted. Some data may be corrupt. Please run fsck.")
	r := Analyse(Input{Boot: boot(fat), BootParts: []string{"sda1"}})
	if r.Fired(Unclean) {
		t.Fatalf("the boot partition's FAT flag raised AL-BOOT-5: %+v", r.Findings)
	}
	if len(r.Notes) != 3 || !strings.Contains(r.Notes[2], "boot partition (sda1)") || !strings.Contains(r.Findings[0].Text, "boot partition (sda1)") {
		t.Fatalf("notes %v, AL-BOOT-6 %q", r.Notes, r.Findings[0].Text)
	}
	journald := Entry{Ident: "systemd-journald", Message: "File /var/log/journal/x/system.journal corrupted or uncleanly shut down, renaming and replacing."}
	if r := Analyse(Input{Boot: boot(fat, journald), BootParts: []string{"sda1"}}); !r.Fired(Unclean) || strings.Contains(r.Findings[0].Text+r.Findings[1].Text, "FAT-fs") {
		t.Fatalf("a real unclean shutdown still raises AL-BOOT-5, from journald and not the FAT line: %+v", r.Findings)
	}
	if r := Analyse(Input{Boot: boot(fat)}); !r.Fired(Unclean) {
		t.Fatal("with the boot partitions unknown, the FAT line counts as before")
	}
}

func TestBootParts_QALERT3_ByTypeOrMount(t *testing.T) {
	text := `{"blockdevices":[{"name":"sda","parttype":null,"fstype":null,"mountpoint":null,"children":[
	 {"name":"sda1","parttype":"C12A7328-F81F-11D2-BA4B-00A0C93EC93B","fstype":"vfat","mountpoint":null},
	 {"name":"sda2","parttype":"4f68bce3-e8cd-4db1-96e7-fbcaf984b709","fstype":"ext4","mountpoint":"/"}]},
	 {"name":"sdb","parttype":null,"fstype":null,"mountpoint":null,"children":[{"name":"sdb1","parttype":"0x83","fstype":"vfat","mountpoint":"/boot"},
	 {"name":"sdb2","parttype":"0x83","fstype":"vfat","mountpoint":"/srv"}]}]}`
	if got := strings.Join(BootParts(text), " "); got != "sda1 sdb1" {
		t.Fatalf("boot partitions %q", got)
	}
	if BootParts("lsblk: not found") != nil {
		t.Fatal("unreadable output: none")
	}
}

// The hypervisor decides what the stall and storage alerts tell the operator to look at.
func TestAnalyse_RALERT9_RecommendationFollowsTheMachine(t *testing.T) {
	stall := kmsg(20, "rcu: INFO: rcu_preempt detected stalls on CPUs/tasks:")
	vm := Analyse(Input{Boot: boot(stall), Virt: "kvm"})
	metal := Analyse(Input{Boot: boot(stall), Virt: "none"})
	if !strings.Contains(vm.Findings[0].Do, "hypervisor host") || !strings.Contains(metal.Findings[0].Do, "firmware") {
		t.Fatalf("vm %q, metal %q", vm.Findings[0].Do, metal.Findings[0].Do)
	}
}

// A unit started long after the boot (a timer, a restart) is not part of it: its failure is not AL-BOOT-4.
func TestAnalyse_RALERT9_LaterUnitsAreNotTheBoot(t *testing.T) {
	es := boot(Entry{MessageID: msgStarting, Unit: "dmz-ddns.service", Mono: 4000}, Entry{MessageID: msgFailed, Unit: "dmz-ddns.service", Mono: 4001})
	if r := Analyse(Input{Boot: es}); r.Fired(StackFailed) {
		t.Fatalf("a failure an hour after the boot is not the boot's: %+v", r.Findings)
	}
}

func TestConds_RALERT9_ProblemsThatHoldForTheBoot(t *testing.T) {
	r := Analyse(Input{Boot: boot(Entry{MessageID: msgFailed, Unit: "dmzd.service", Mono: 38})})
	cs := r.Conds()
	if len(cs) != 2 {
		t.Fatalf("conds %+v", cs)
	}
	for _, c := range cs {
		if c.Class != alerts.Problem || c.For != 0 || c.Req != "R-ALERT-9" || !strings.Contains(c.Reason, "; do: ") {
			t.Fatalf("cond %+v", c)
		}
	}
	if cs[0].ID != StackFailed || cs[0].Severity != "critical" || cs[0].Subject != "dmzd.service" {
		t.Fatalf("AL-BOOT-4 %+v", cs[0])
	}
	var nilReport *Report
	if nilReport.Conds() != nil {
		t.Fatal("no report, no conditions")
	}
}

func TestEntries_ParsesJournalctlJSON(t *testing.T) {
	text := `{"MESSAGE":"Startup finished in 2.1s (kernel) + 40.2s (userspace) = 42.3s.","MESSAGE_ID":"b07a249cd024414a82dd00cd181378ff","__MONOTONIC_TIMESTAMP":"42300000"}
not json
{"MESSAGE":[104,105],"_TRANSPORT":"kernel","__MONOTONIC_TIMESTAMP":"1000"}`
	es := Entries(text)
	if len(es) != 2 || es[0].MessageID != msgFinished || es[0].Mono != 42.3 || es[1].Message != "" || es[1].Transport != "kernel" {
		t.Fatalf("%+v", es)
	}
	if Seconds("1min 2.5s") != 62.5 || Seconds("850ms") != 0.85 {
		t.Fatal("durations")
	}
}

// Scan reads the current boot bounded to its first 15 minutes, the machine type and the previous boot's keepalived; a missing previous boot is no input.
func TestScan_RALERT9_ReadsTheBootBounded(t *testing.T) {
	f := &apply.FakeRunner{}
	f.On(`^journalctl -b 0 `, apply.Result{Stdout: `{"MESSAGE":"FAT-fs (vda1): Volume was not properly unmounted.","_TRANSPORT":"kernel","__MONOTONIC_TIMESTAMP":"3000000"}`})
	f.On(`^systemd-detect-virt`, apply.Result{Stdout: "kvm\n"})
	f.On(`^journalctl -b -1 `, apply.Result{Code: 1, Stderr: "Data from the specified boot (-1) is not available"})
	f.On(`^lsblk -J`, apply.Result{Stdout: `{"blockdevices":[{"name":"vda","children":[{"name":"vda1","parttype":"0x83","fstype":"ext4","mountpoint":"/"}]}]}`})
	r := Scan(context.Background(), f, time.Unix(1000, 0))
	if r.Virt != "kvm" || !r.Fired(Unclean) {
		t.Fatalf("%+v", r)
	}
	if got := f.Ran("--until @1900"); len(got) != 1 {
		t.Fatalf("journal read not bounded: %v", f.Log)
	}
	f.On(`^systemctl is-system-running`, apply.Result{Stdout: "starting\n", Code: 1})
	if !Starting(context.Background(), f) {
		t.Fatal("starting")
	}
	f.On(`^systemctl is-system-running`, apply.Result{Stdout: "degraded\n", Code: 1})
	if Starting(context.Background(), f) {
		t.Fatal("degraded is finished")
	}
}
