// SPDX-License-Identifier: GPL-3.0-or-later
//go:build duoroot && linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestReleaseRootRetainsSealedBytes(t *testing.T) {
	r := releaseRoot{files: make(map[string]*os.File)}
	defer r.close()
	data := []byte("test inode bytes")
	if err := r.keep("test", data); err != nil {
		t.Fatal(err)
	}
	f := r.files["test"]
	data[0] = 'X'
	if _, err := f.WriteAt(data[:1], 0); !errors.Is(err, unix.EPERM) {
		t.Fatalf("sealed write: %v", err)
	}
	b := make([]byte, len(data))
	if _, err := f.ReadAt(b, 0); err != nil || string(b) != "test inode bytes" {
		t.Fatal(string(b), err)
	}
}
func TestReleaseRootRejectsIncompleteDocuments(t *testing.T) {
	name := filepath.Join(t.TempDir(), "short")
	if err := os.WriteFile(name, []byte("not a release"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if r, err := mountRelease(int(f.Fd()), int(f.Fd())); err == nil {
		r.close()
		t.Fatal("short archive accepted")
	}
	if _, err := f.Stat(); err != nil {
		t.Fatal("caller lost its fd", err)
	}
}
