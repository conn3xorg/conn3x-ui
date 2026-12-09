// Copyright (c) The Conn3x Authors
// SPDX-License-Identifier: MPL-2.0

package main

import "fmt"

// errDataLocked is a second serve on one -data. It would end the first's
// runs as left behind by a crash, and share its credentials directories.
func errDataLocked(dir string) error {
	return fmt.Errorf("another conn3x-ui is serving from -data %s: stop it first, or give this one a -data of its own", dir)
}
