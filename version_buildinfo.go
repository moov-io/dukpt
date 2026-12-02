// Licensed to The Moov Authors under one or more contributor
// license agreements. See the NOTICE file distributed with
// this work for additional information regarding copyright
// ownership. The Moov Authors licenses this file to you under
// the Apache License, Version 2.0 (the "License"); you may
// not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

//go:build !tinygo

package dukpt

import "runtime/debug"

const modulePath = "github.com/moov-io/dukpt"

// When a build does not set Version with ldflags, such as go install or an
// import from another module, read the module version from the Go build info.
func init() {
	if Version != "dev" {
		return
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		if v := versionFromBuildInfo(info); v != "" {
			Version = v
		}
	}
}

func versionFromBuildInfo(info *debug.BuildInfo) string {
	if info.Main.Path == modulePath {
		return usable(info.Main.Version)
	}
	for _, dep := range info.Deps {
		if dep.Path == modulePath {
			return usable(dep.Version)
		}
	}
	return ""
}

func usable(v string) string {
	if v == "(devel)" {
		return ""
	}
	return v
}
