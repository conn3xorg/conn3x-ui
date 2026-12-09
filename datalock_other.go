// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build !(linux || darwin || freebsd || openbsd || netbsd || dragonfly || windows)

package main

import "io"

// lockData does nothing here: run one conn3x-ui per -data.
func lockData(string) (io.Closer, error) { return io.NopCloser(nil), nil }
