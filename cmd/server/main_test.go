// Copyright 2020 The Moov Authors
// Use of this source code is governed by an Apache License
// license that can be found in the LICENSE file.

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const runMainEnv = "DUKPT_RUN_MAIN"

func TestInvalidAdminAddress(t *testing.T) {
	if os.Getenv(runMainEnv) == "1" {
		main()
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestInvalidAdminAddress$")
	cmd.Env = append(os.Environ(), runMainEnv+"=1", "HTTP_ADMIN_BIND_ADDRESS=invalid", "HTTP_BIND_ADDRESS=127.0.0.1:0")
	out, err := cmd.CombinedOutput()

	var exitErr *exec.ExitError
	require.True(t, errors.As(err, &exitErr), "output: %s", out)
	require.Equal(t, 1, exitErr.ExitCode(), "output: %s", out)
	require.Contains(t, string(out), "problem starting admin http")
	require.NotContains(t, string(out), "panic")
}

// runCLI runs the dukptcli binary at bin with args. It returns the combined output
// and the exit code.
func runCLI(t *testing.T, bin string, args ...string) (string, int) {
	t.Helper()
	out, err := exec.Command(bin, args...).CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	var exitErr *exec.ExitError
	require.True(t, errors.As(err, &exitErr), "output: %s", out)
	return string(out), exitErr.ExitCode()
}

func buildCLI(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "dukptcli")
	out, err := exec.Command("go", "build", "-o", bin, "github.com/moov-io/dukpt/cmd/dukptcli").CombinedOutput()
	require.NoError(t, err, "build: %s", out)
	return bin
}

// An empty -en.iv or -de.iv uses an all-zero initial vector, the same as the
// REST API and the Go library. A non-empty value that is not hex is an error.
func TestCLI_EmptyIVDefaultsToZeros(t *testing.T) {
	bin := buildCLI(t)
	const tk = "042666b49184cfa368de9628d0397bc9"
	const plaintext = "0123456789ABCDEF"

	encrypt := func(iv string) string {
		out, code := runCLI(t, bin, "-en", "-algorithm", "des", "-en.tk", tk, "-en.iv", iv, "-en.data", plaintext)
		require.Equal(t, 0, code, "output: %s", out)
		return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out), "RESULT: "))
	}

	omitted, code := runCLI(t, bin, "-en", "-algorithm", "des", "-en.tk", tk, "-en.data", plaintext)
	require.Equal(t, 0, code, "output: %s", omitted)
	zeros := encrypt("0000000000000000")
	require.Equal(t, zeros, encrypt(""))
	require.Equal(t, zeros, strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(omitted), "RESULT: ")))
	require.NotEqual(t, zeros, encrypt("0102030405060708"))

	for _, iv := range []string{"", "0000000000000000"} {
		out, code := runCLI(t, bin, "-de", "-algorithm", "des", "-de.tk", tk, "-de.iv", iv, "-de.data", zeros)
		require.Equal(t, 0, code, "output: %s", out)
		require.Contains(t, out, "RESULT: "+plaintext)
	}
	out, code := runCLI(t, bin, "-de", "-algorithm", "des", "-de.tk", tk, "-de.data", zeros)
	require.Equal(t, 0, code, "output: %s", out)
	require.Contains(t, out, "RESULT: "+plaintext)

	for _, mode := range []string{"en", "de"} {
		dataFlag := "-" + mode + ".data"
		out, code := runCLI(t, bin, "-"+mode, "-algorithm", "des", "-"+mode+".tk", tk, "-"+mode+".iv", "zz", dataFlag, plaintext)
		require.Equal(t, 2, code, "output: %s", out)
		require.Contains(t, out, "invalid hex value for iv")
	}

	out, code = runCLI(t, bin, "-h")
	require.Equal(t, 0, code, "output: %s", out)
	require.Equal(t, 2, strings.Count(out, "initial vector (hex; defaults to zeros if empty)"), "output: %s", out)
}
