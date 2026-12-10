# The dmzd SELinux module

`dmzd_t`, the confined domain of the dmzd daemon ([Q-FED-8](../../docs/decision/Q-FED-8.md)). Fedora first; reference-policy form so the
RHEL family can take it.

Build and load (on a node with `selinux-policy-devel`):

    make -f /usr/share/selinux/devel/Makefile dmzd.pp
    semodule -i dmzd.pp
    restorecon -RF /usr/bin/dmzd /etc/dmz /var/lib/dmz /run/dmz /var/log/dmz
    systemctl restart dmzd          # ps -eZ | grep dmzd shows dmzd_t

The domain is declared `permissive` until a whole `rig-fed-1a-stage` series shows no denial of `dmzd_t`: every phase prints its AVC lines in
the job log (`FD.SELINUX.<phase>.avc`). A rule is added from those lines, reviewed, never by pasting `audit2allow -M` output.
