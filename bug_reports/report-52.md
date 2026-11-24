# report-52: the installer login is refused at the console: its shell is not in /etc/shells

- **Status:** fixed in 1.40.87 (field proof pending: dmzd-0)
- **Found:** 2026-11-23, owner, console login as `installer` on dmzd-0 (1.40.84)
- **Area:** security (installer account)
- **Requirements:** R-SEC-44, R-SEC-46
- **Severity:** high: the console-only setup login cannot log in at all, on every Arch box

## What happens

    login[1423]: pam_shells(login:auth): User has an invalid shell '/usr/lib/dmz/installer-shell'

`dmzctl installer enable` (and `provision start`, which calls it) creates the account with the login shell `/usr/lib/dmz/installer-shell`. Arch's
`login` stack (`system-login`) has `auth required pam_shells.so`, which refuses any shell that `/etc/shells` does not list. Nothing listed it.

## Expected

The installer account can log in at the console with the documented password.

## Fix and test

`installer enable` lists the shell in `/etc/shells` (once, atomically, the other lines kept; the file is created if missing) before it sets the
password; `installer disable` takes the line out again and leaves the rest as it was. Test: `TestInstaller_RSEC44_ShellIsListedInEtcShells` (stock
file, a file without a final newline, no file; enable twice, then disable), which fails on the old code. The account tests had faked `useradd` and
never met PAM; R-SEC-44 still has its gap "nothing run on a real system".

Workaround on 1.40.86 and older: `echo /usr/lib/dmz/installer-shell | sudo tee -a /etc/shells`.

## Related decisions

Q-WEB-8 (the installer account), Q-CLI-18 (provisioning creates it).
