# report-109: provisioning does not start after a takeover when a group "installer" is left without its user

- **Status:** fixed in 2.1.48
- **Found:** 2026-12-06, rig 1b runs 1351, 1354, 1357, 1358 (rig-1b-provision on 2.1.46 and 2.1.47), check `P1.provision`
- **Area:** internal/ctl/installer (the installer account, `userAdd`), internal/ctl/fasttakeover (`startProvisioning`)
- **Requirements:** R-SEC-44 (installer account), R-SEC-46, R-CLI-71 (provisioning after the auto-confirm), R-LOG-12
- **Severity:** medium: a box that has had an installer account before cannot be provisioned from the page until the group is removed by hand

## What happens

After `dmzctl takeover` confirmed itself, provisioning never came on: no webbs, no opening, no installer account. dmzctl's journal on the node
(run 1358) shows where it stopped:

    step takeover: provision start --address 192.168.177.1
    exec [9] useradd -m -s /usr/lib/dmz/installer-shell installer
          stderr: useradd: group installer exists - if you want to add this user to that group, use -g.

The box had a group `installer` with no user of that name, left from an earlier account. A plain `useradd` refuses that. The failure was
printed only on the takeover unit's output, which goes nowhere an admin looks, so the takeover looked clean.

It passed on 2.1.35 (run 1332) because the group was not there then; how the group came to outlive its user on rig 1b is not known (`userdel -r`
removes a user's own group unless another user is in it).

## Fix and test

- The account joins a leftover group of its name as its primary group (`useradd ... -g installer installer`); the probe account the same.
  `TestInstaller_RSEC44_EnableJoinsALeftoverGroup` fails on the old code.
- `startProvisioning` writes the failure into dmzctl's journal as a step (`takeover: provisioning did not start (exit N)`).
- The rig check P1.provision records dmzctl's journal when provisioning did not start.
