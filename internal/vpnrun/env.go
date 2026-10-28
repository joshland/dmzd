// SPDX-License-Identifier: GPL-2.0-only

package vpnrun

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
)

// OSEnv is the real machine.
type OSEnv struct{ TmpDir string }

func (OSEnv) Run(argv []string) (Result, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return Result{Stdout: so.String(), Stderr: se.String()}, nil
	case errors.As(err, &ee):
		return Result{Code: ee.ExitCode(), Stdout: so.String(), Stderr: se.String()}, nil
	}
	return Result{}, err
}

func (OSEnv) ReadFile(p string) ([]byte, error) { return os.ReadFile(p) }

func (OSEnv) Exists(p string) bool { _, err := os.Stat(p); return err == nil }

func (e OSEnv) TempFile(data []byte) (string, func(), error) {
	f, err := os.CreateTemp(e.TmpDir, ".wg-")
	if err != nil {
		return "", nil, err
	}
	rm := func() { _ = os.Remove(f.Name()) }
	if _, err := f.Write(data); err != nil {
		f.Close()
		rm()
		return "", nil, err
	}
	if err := f.Close(); err != nil {
		rm()
		return "", nil, err
	}
	return f.Name(), rm, nil
}

func (OSEnv) Logf(msg string) { os.Stderr.WriteString(msg + "\n") }
