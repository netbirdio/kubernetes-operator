//go:build e2e

package e2e

// Dependabot only updates this module for dependencies listed in its go.mod.
// These imports keep the root module's direct dependencies listed here, so a
// bump in root also tidies test/e2e in the same PR.
import (
	_ "github.com/fluxcd/pkg/runtime/patch"
	_ "github.com/netbirdio/kube-egress-forwarder/pkg/forwarder"
	_ "github.com/onsi/ginkgo/v2"
	_ "github.com/onsi/gomega"
	_ "golang.org/x/mod/modfile"
)
