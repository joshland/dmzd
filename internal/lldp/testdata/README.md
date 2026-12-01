Hand-written fixtures in the format of `lldpctl -f json` of lldpd 1.0.x, from memory of that format; not captured from a device. All names and addresses
are documentation values.

`networkctl-one.json` is in the shape of `networkctl lldp --json=short` of systemd 262, taken from one real reading on a development machine (the keys, the
Raw* byte arrays, the numeric EnabledCapabilities) with every value replaced by a documentation value. `networkctl-two-links.json` is a hand-written variant of
that shape; `networkctl-empty.json` is the shape with no link as I expect networkd to print it: not captured.
