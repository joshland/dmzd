// SPDX-License-Identifier: GPL-2.0-only

// Package version holds the build version of the dmzd binaries.
// It is set at link time: go build -ldflags "-X git.ashbyte.com/Firewallers/dmzd/internal/version.Version=1.2.3".
package version

// Version is the build version (CLAUDE.md, Versioning). It is a var so that a release build can override it with -ldflags -X.
var Version = "1.40.103"
