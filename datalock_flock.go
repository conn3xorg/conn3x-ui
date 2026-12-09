// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package main

import (
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// lockData keeps any other conn3x-ui from serving from dir until the
// returned file is closed, or the process ends.
func lockData(dir string) (io.Closer, error) {
	f, err := os.OpenFile(filepath.Join(dir, "serve.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if err == syscall.EWOULDBLOCK {
			return nil, errDataLocked(dir)
		}
		return nil, err
	}
	return f, nil
}
