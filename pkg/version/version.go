// SPDX-License-Identifier: BSD-3-Clause

package version

import (
	"runtime/debug"
)

const (
	NetbirdClientImage       = "ghcr.io/netbirdio/netbird:0.85.1@sha256:bcdc996fb0435aecc41f9cd25862424e899ede8842b9d71ea85b89e35796a74c"
	KubeApiProxyImage        = "ghcr.io/netbirdio/netbird-kubeapi-proxy:v0.0.7@sha256:12f6eb1f986985be2a7125ddec69abe8d220b7e65c9268e3cbc1c99aaebf47ea"
	KubeEgressForwarderImage = "ghcr.io/netbirdio/kube-egress-forwarder:v0.0.4@sha256:120a37e93bdf06c19954e81d92ae7f6bf37585e224d02fa5223c947910f28709"
)

// version is the operator version the build sets with
// -ldflags "-X github.com/netbirdio/kubernetes-operator/pkg/version.version=...".
// The Makefile builds cmd/main.go as a file, which leaves the module version
// and VCS details out of the build info, so this is the only version a release
// binary carries.
var version string

// BuildVersion returns the operator version: the one set at build time, or else
// the module version from the build info, or "devel" for a build of a modified
// or unversioned tree.
func BuildVersion() string {
	if version != "" {
		return version
	}
	bi, ok := debug.ReadBuildInfo()
	return buildInfoVersion(bi, ok)
}

func buildInfoVersion(bi *debug.BuildInfo, ok bool) string {
	if !ok {
		return "unknown"
	}

	modified := true
	for _, s := range bi.Settings {
		if s.Key == "vcs.modified" {
			if s.Value == "false" {
				modified = false
			}
			break
		}
	}

	develVersion := "devel"
	if modified {
		return develVersion
	}
	if bi.Main.Version == "" {
		return develVersion
	}
	return bi.Main.Version
}
