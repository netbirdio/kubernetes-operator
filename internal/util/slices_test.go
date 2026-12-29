// SPDX-License-Identifier: BSD-3-Clause

package util

import (
	"testing"

	"github.com/go-openapi/testify/v2/assert"
)

func TestEquivalent(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		x    []string
		y    []string
		want bool
	}{
		{name: "nil and empty", x: nil, y: []string{}, want: true},
		{name: "same order", x: []string{"a", "b"}, y: []string{"a", "b"}, want: true},
		{name: "different order", x: []string{"a", "b"}, y: []string{"b", "a"}, want: true},
		{name: "same duplicates", x: []string{"a", "b", "a"}, y: []string{"a", "a", "b"}, want: true},
		{name: "different length", x: []string{"a"}, y: []string{"a", "b"}, want: false},
		{name: "different values", x: []string{"a", "b"}, y: []string{"a", "c"}, want: false},
		{name: "duplicate only in x", x: []string{"a", "a"}, y: []string{"a", "b"}, want: false},
		{name: "duplicate only in y", x: []string{"a", "b"}, y: []string{"a", "a"}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, Equivalent(tt.x, tt.y))
		})
	}
}
