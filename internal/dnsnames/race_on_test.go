// SPDX-License-Identifier: GPL-2.0-only

//go:build race

package dnsnames

// raceOn: the race detector slows the intake by several times, so the rate floor of TestIntake_RDNSN4_AcceptsAnyRate is lower under it (CI run 567: 1377 events/s with four jobs
// sharing four CPUs under -race, against a floor of 2000).
const raceOn = true
