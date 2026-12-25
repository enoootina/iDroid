// SPDX-License-Identifier: GPL-3.0-or-later
//go:build duoroot && linux

package main

import "C"

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/cgo"

	"golang.org/x/sys/unix"
)

// This bridge is linked only to the release bootstrap executable. Its caller
// passes the two source documents. It takes no executable fd or approval bit.
type releaseRoot struct {
	archive, volume *os.File
	ref             *image
	files           map[string]*os.File
	work            string
}

func (r *releaseRoot) close() {
	for _, f := range r.files {
		f.Close()
	}
	if r.ref != nil {
		r.ref.Close()
	}
	if r.volume != nil {
		r.volume.Close()
	}
	if r.archive != nil {
		r.archive.Close()
	}
	if r.work != "" {
		os.RemoveAll(r.work)
	}
}

func readOnlySource(fd int) (*os.File, error) {
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	if err != nil || flags&unix.O_ACCMODE != unix.O_RDONLY {
		return nil, fmt.Errorf("read-only restore document required")
	}
	n, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 8)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(n), "restore document"), nil
}

func (r *releaseRoot) keep(path string, data []byte) error {
	fd, err := unix.MemfdCreate(filepath.Base(path), unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), path)
	if _, err = f.Write(data); err == nil {
		_, err = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_GROW|unix.F_SEAL_SHRINK|unix.F_SEAL_SEAL)
	}
	if err != nil {
		f.Close()
		return err
	}
	r.files[path] = f
	return nil
}

func mountRelease(volumeFD, archiveFD int) (root *releaseRoot, err error) {
	r := &releaseRoot{files: make(map[string]*os.File)}
	defer func() {
		if err != nil {
			r.close()
		}
	}()
	if r.archive, err = readOnlySource(archiveFD); err != nil {
		return nil, err
	}
	if r.volume, err = readOnlySource(volumeFD); err != nil {
		return nil, err
	}
	if r.work, err = os.MkdirTemp(".", ".duo-root-"); err != nil {
		return nil, err
	}
	if r.ref, err = verifiedReleaseVolume(r.archive, r.volume, r.work); err != nil {
		return nil, err
	}
	// apfs_role in the release APSB that readDuoBootImage also pins in full.
	var role [2]byte
	if _, err = io.ReadFull(io.NewSectionReader(r.ref.source, 65536*4096+964, 2), role[:]); err != nil {
		return nil, err
	}
	if role != [2]byte{1, 0} {
		return nil, fmt.Errorf("expected a System-role APFS volume")
	}
	if err = readDuoBootImage(r.ref, r.keep); err != nil {
		return nil, err
	}
	trust, err := os.ReadFile(filepath.Join(r.work, "StaticTrustCache"))
	if err != nil {
		return nil, err
	}
	if err = r.keep("StaticTrustCache", trust); err != nil {
		return nil, err
	}
	return r, nil
}

//export DuoMountRelease
func DuoMountRelease(volumeFD, archiveFD C.int) C.ulonglong {
	root, err := mountRelease(int(volumeFD), int(archiveFD))
	if err != nil {
		fmt.Fprintln(os.Stderr, "Duo system volume:", err)
		return 0
	}
	return C.ulonglong(cgo.NewHandle(root))
}

//export DuoOpenReleaseFile
func DuoOpenReleaseFile(handle C.ulonglong, path *C.char) C.int {
	f := cgo.Handle(handle).Value().(*releaseRoot).files[C.GoString(path)]
	if f == nil {
		return -1
	}
	n, err := unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 8)
	if err != nil {
		return -1
	}
	return C.int(n)
}

//export DuoUnmountRelease
func DuoUnmountRelease(handle C.ulonglong) {
	h := cgo.Handle(handle)
	h.Value().(*releaseRoot).close()
	h.Delete()
}
