// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"flag"
	"testing"

	"github.com/go-openapi/testify/v2/require"
	"sigs.k8s.io/controller-runtime/pkg/webhook"
)

func TestWebhookPort(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		args     []string
		expected int
	}{
		{name: "default", expected: 9443},
		{name: "custom", args: []string{"--webhook-port=8443"}, expected: 8443},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var port int
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			bindWebhookPortFlag(fs, &port)
			require.NoError(t, fs.Parse(tt.args))

			server, ok := newWebhookServer(port).(*webhook.DefaultServer)
			require.True(t, ok)
			require.Equal(t, tt.expected, server.Options.Port)
		})
	}
}
