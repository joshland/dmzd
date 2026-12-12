# report-132: on Fedora (SELinux enforcing) every apply fails at /etc/profile.d/10-tz.sh

**Status:** fixed in 2.1.84 (policy module 1.5.3); proved by rig-fed pair run 1632 (19 of 19, enforcing, 0 denials of dmzd)
**Found:** 2026-12-12, rig-fed pair run 1629 (2.1.83), phase FP.PREP
**Area:** packaging/selinux
**Requirements:** R-TIME-17
**Severity:** high on Fedora: no apply goes through, so dmzd rolls back every change

## What happens

R-TIME-17 (2.1.79) renders `/etc/profile.d/10-tz.sh`. Fedora labels `/etc/profile.d` `bin_t`, and the module gave dmzd_t write rights only on
`etc_t` directories. The temporary file dmzd creates next to the target is refused:

    rolling back: the apply failed: /etc/profile.d/10-tz.sh: cannot write: open /etc/profile.d/.dmz-tmp-...: permission denied
    AVC 1x dmzd_t -> bin_t dir { write } comm=dmzd name=profile.d

## Fix

Module 1.5.3: dmzd_t may add and remove names in a `bin_t` directory, and a file it creates there is labelled `etc_t`
(`filetrans_pattern(dmzd_t, bin_t, etc_t, file)`), so it gets no right on any `bin_t` file. A type rule cannot name the path, so the directory
rights hold on every `bin_t` directory.

## The other two files

The apply had stopped at the first denial, so `/etc/environment` and `/etc/systemd/system.conf.d/10-tz.conf` were not reached in run 1629; run
1632 wrote all three with no denial, so they need no rule.

## Why it was missed

No rig-fed run happened between 2.1.79 and this round; the local tests run without SELinux.
