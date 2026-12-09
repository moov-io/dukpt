// Copyright 2020 The Moov Authors
// Use of this source code is governed by an Apache License
// license that can be found in the LICENSE file.

package main

import (
	"errors"
	"os"
	"os/exec"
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
