// SPDX-License-Identifier: GPL-2.0-only

package mcp

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// The `path` argument (R-AI-3): the model can point a tool at a config file, never at a secret. A path is refused when its name is
// a secret name, when it is under /etc/dmz/ and is not gateway.yml, or when it is outside the user's home and the current
// directory (except /etc/dmz/gateway.yml). A symlink is followed once and the target is checked the same way.

// MainConfig is the one file under /etc/dmz that a tool may read.
const MainConfig = "/etc/dmz/gateway.yml"

// SplitConfig is the shared part of the two-file configuration (R-CFG-58); reading it gives the merged document (R-CFG-59), so a tool sees the whole.
const SplitConfig = "/etc/dmz/dmzd.yml"

func isMainConfig(abs string) bool { return abs == MainConfig || abs == SplitConfig }

const maxConfigBytes = 1 << 20

var secretSuffixes = []string{".secret", ".key", ".token"}

// deniedDirs are credential directories: nothing under them is a config, whatever its name (R-AI-3).
var deniedDirs = []string{".ssh", ".gnupg", ".aws", ".kube", ".docker", ".password-store", ".netrc", ".config/dmz", ".config/gcloud", ".config/gh"}

// lexicalCheck refuses a path by its name alone (before it is looked at).
func lexicalCheck(abs string) error {
	low := strings.ToLower(abs)
	for _, suf := range secretSuffixes {
		if strings.HasSuffix(low, suf) {
			return fmt.Errorf("%s is a secret file (*%s): the tools never read those", abs, suf)
		}
	}
	// Only YAML files are configs: an arbitrary file (an ssh key, a dotfile) is never read, even inside the home directory.
	if ext := filepath.Ext(low); ext != ".yml" && ext != ".yaml" {
		return fmt.Errorf("%s is not a .yml or .yaml file: the tools read gateway configs only", abs)
	}
	slashed := "/" + strings.Trim(filepath.ToSlash(low), "/") + "/"
	for _, d := range deniedDirs {
		if strings.Contains(slashed, "/"+d+"/") {
			return fmt.Errorf("%s is in a credentials directory (%s): the tools never read those", abs, d)
		}
	}
	if strings.HasPrefix(abs, "/etc/dmz/") && !isMainConfig(abs) {
		return fmt.Errorf("%s is under /etc/dmz/: only %s (or %s) can be read", abs, MainConfig, SplitConfig)
	}
	return nil
}

// allowedRoot reports whether abs is under the user's home or the current directory, or is the main config.
func allowedRoot(abs string) bool {
	if isMainConfig(abs) {
		return true
	}
	var roots []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		roots = append(roots, filepath.Clean(home))
	}
	if wd, err := os.Getwd(); err == nil {
		roots = append(roots, filepath.Clean(wd))
	}
	for _, r := range roots {
		if r == "/" {
			continue
		}
		if abs == r || strings.HasPrefix(abs, r+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// readConfigPath returns the content of a config file named by a `path` argument, and its resolved path.
func readConfigPath(p string) ([]byte, string, error) {
	if p == "" {
		return nil, "", errors.New("path is empty")
	}
	abs, err := filepath.Abs(expandHome(p))
	if err != nil {
		return nil, "", fmt.Errorf("cannot use the path %s", p)
	}
	abs = filepath.Clean(abs)
	if err := lexicalCheck(abs); err != nil {
		return nil, "", err
	}
	fi, err := os.Lstat(abs)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, "", fmt.Errorf("%s does not exist", abs)
		}
		return nil, "", fmt.Errorf("cannot read %s", abs)
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		target, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return nil, "", fmt.Errorf("cannot follow the symlink %s", abs)
		}
		if err := lexicalCheck(target); err != nil {
			return nil, "", err
		}
		abs = target
		if fi, err = os.Lstat(abs); err != nil {
			return nil, "", fmt.Errorf("cannot read %s", abs)
		}
	}
	if !allowedRoot(abs) {
		return nil, "", fmt.Errorf("%s is outside your home directory and the current directory", abs)
	}
	if !fi.Mode().IsRegular() {
		return nil, "", fmt.Errorf("%s is not a regular file", abs)
	}
	if fi.Size() > maxConfigBytes {
		return nil, "", fmt.Errorf("%s is larger than 1 MiB", abs)
	}
	b, err := config.ReadFile(abs) // R-CFG-59
	if err != nil {
		return nil, "", fmt.Errorf("cannot read %s", abs)
	}
	return b, abs, nil
}
