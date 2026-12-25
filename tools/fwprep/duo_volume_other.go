// SPDX-License-Identifier: GPL-3.0-or-later
//go:build !linux

package main

import (
	"fmt"
	"os"
)

func checkDuoVolumeFD(volume *os.File, work string) error {
	return fmt.Errorf("live volume descriptor handoff requires Linux or Android")
}

func checkDuoVolumeSource(volume, archive *os.File, ref *image, work string) error {
	return fmt.Errorf("release volume handoff requires Linux or Android")
}
