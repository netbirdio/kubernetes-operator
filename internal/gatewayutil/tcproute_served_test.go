// SPDX-License-Identifier: BSD-3-Clause

package gatewayutil

import (
	"testing"

	"github.com/go-openapi/testify/v2/assert"
	"github.com/go-openapi/testify/v2/require"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	gwv1alpha2 "sigs.k8s.io/gateway-api/apis/v1alpha2"
)

func TestTCPRouteServed(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		version string
		served  bool
	}{
		{name: "v1alpha2 served", version: "v1alpha2", served: true},
		{name: "only v1 served", version: "v1"},
		{name: "no TCPRoute"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mapper := meta.NewDefaultRESTMapper(nil)
			if tc.version != "" {
				gvk := schema.GroupVersionKind{Group: gwv1alpha2.GroupName, Version: tc.version, Kind: "TCPRoute"}
				mapper.Add(gvk, meta.RESTScopeNamespace)
			}

			served, err := TCPRouteServed(mapper)
			require.NoError(t, err)
			assert.Equal(t, tc.served, served)
		})
	}
}
