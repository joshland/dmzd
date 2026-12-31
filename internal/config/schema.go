// SPDX-License-Identifier: GPL-2.0-only

package config

// SchemaLatest is the newest configuration schema this dmzd reads and writes (R-CFG-68, Q-CFG-19). schema_version is a running serial of the
// configuration's layout: 1 the one-file gateway.yml, 2 the two files (R-CFG-58), 3 the layout of Q-CFG-18 and Q-CFG-20 (the pair's shared HA keys in
// ha_shared, the zones defined in dmzd.yml, links in node.yml). A later layout change takes the next number with its migration (dmzctl migrate upgrade).
// Every schema from 2 on has the schema 2 features.
const SchemaLatest = 3
