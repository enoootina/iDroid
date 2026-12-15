// SPDX-License-Identifier: GPL-3.0-or-later
//go:build !linux

package main

import "fmt"

func appOSCmd([]string) error {
	return fmt.Errorf("appos requires Linux or Android with RENAME_NOREPLACE")
}
