// SPDX-License-Identifier: BSD-3-Clause

package gatewayutil

import (
	"errors"
	"testing"

	"github.com/go-openapi/testify/v2/assert"
	"github.com/go-openapi/testify/v2/require"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	gwv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func TestTCPRouteVersion(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		served []string
		want   string
	}{
		{name: "both served", served: []string{"v1alpha2", "v1"}, want: "v1"},
		{name: "only v1 served", served: []string{"v1"}, want: "v1"},
		{name: "only v1alpha2 served", served: []string{"v1alpha2"}, want: "v1alpha2"},
		{name: "no TCPRoute"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			mapper := meta.NewDefaultRESTMapper(nil)
			for _, version := range tc.served {
				gvk := schema.GroupVersionKind{Group: gwv1.GroupName, Version: version, Kind: "TCPRoute"}
				mapper.Add(gvk, meta.RESTScopeNamespace)
			}

			version, err := TCPRouteVersion(mapper)
			require.NoError(t, err)
			assert.Equal(t, tc.want, version)
		})
	}
}

type failingMapper struct {
	meta.RESTMapper
	err error
}

func (m failingMapper) RESTMapping(schema.GroupKind, ...string) (*meta.RESTMapping, error) {
	return nil, m.err
}

// A failed lookup must not read as TCPRoute not being served.
func TestTCPRouteVersionLookupError(t *testing.T) {
	t.Parallel()

	lookupErr := errors.New("connection refused")
	version, err := TCPRouteVersion(failingMapper{err: lookupErr})
	require.ErrorIs(t, err, lookupErr)
	assert.Empty(t, version)
}
