// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import "testing"

// A second serve on one -data is refused until the first lets go.
func TestLockData(t *testing.T) {
	dir := t.TempDir()
	lock, err := lockData(dir)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := lockData(dir); err == nil {
		second.Close()
		t.Fatal("two serves hold one -data")
	}
	lock.Close()
	lock, err = lockData(dir)
	if err != nil {
		t.Fatalf("after the first let go: %v", err)
	}
	lock.Close()
}
