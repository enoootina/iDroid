// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Child ABI: 3 = opened APFS volume, 4 = static trust cache,
// 5 = launchd and 6 = dyld. Verified executable bytes are sealed before exec.
func checkDuoVolumeFD(volume *os.File, work string) error {
	return checkDuoVolumeSource(volume, nil, nil, work)
}

func checkDuoVolumeSource(volume, archive *os.File, ref *image, work string) error {
	trust, err := os.Open(filepath.Join(work, "StaticTrustCache"))
	if err != nil {
		return err
	}
	defer trust.Close()
	images := map[string]*os.File{}
	defer func() {
		for _, f := range images {
			f.Close()
		}
	}()
	consume := func(path string, data []byte) error {
		fd, err := unix.MemfdCreate(filepath.Base(path), unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
		if err != nil {
			return fmt.Errorf("memfd %s: %w", path, err)
		}
		f := os.NewFile(uintptr(fd), path)
		images[path] = f
		if _, err = f.Write(data); err != nil {
			return err
		}
		_, err = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL)
		return err
	}
	if ref != nil {
		err = readDuoBootImage(ref, consume)
	} else {
		err = readDuoBootFiles(volume, "selected DMG", consume)
	}
	if err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	mode := "--duo-volume-fds"
	if archive != nil {
		mode = "--duo-release-fds"
	}
	cmd := exec.Command(filepath.Join(filepath.Dir(self), "libikernel.so"), mode)
	cmd.ExtraFiles = []*os.File{volume, trust, images["sbin/launchd"], images["usr/lib/dyld"]}
	if archive != nil {
		cmd.ExtraFiles = append(cmd.ExtraFiles, archive)
	}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}
