// SPDX-License-Identifier: BSD-3-Clause

package util

import "strings"

// Without return all of x in same order without y
func Without[T comparable](x []T, y T) []T {
	var ret []T
	for _, v := range x {
		if v != y {
			ret = append(ret, v)
		}
	}
	return ret
}

// Equivalent return true if x and y are equal when sorted
func Equivalent[T comparable](x, y []T) bool {
	if len(x) != len(y) {
		return false
	}

	counts := make(map[T]int)
	for _, v := range x {
		counts[v]++
	}
	for _, v := range y {
		if counts[v] == 0 {
			return false
		}
		counts[v]--
	}

	return true
}

// SplitTrim split string and trim whitespace
func SplitTrim(str, sep string) []string {
	if len(str) == 0 {
		return nil
	}
	sp := strings.Split(str, sep)
	ret := make([]string, 0, len(sp))
	for _, v := range sp {
		ret = append(ret, strings.TrimSpace(v))
	}
	return ret
}
