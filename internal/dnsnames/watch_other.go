// SPDX-License-Identifier: GPL-2.0-only

//go:build !linux

package dnsnames

import (
	"context"
	"errors"
)

// Watch needs inotify; the daemon runs on Linux only.
func Watch(context.Context, []string, func(string)) error {
	return errors.New("file watching needs Linux (inotify)")
}
