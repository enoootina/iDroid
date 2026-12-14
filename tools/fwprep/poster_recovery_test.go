// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPosterRecovery(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "root")
	for _, rel := range posterPaths {
		path := filepath.Join(root, rel)
		if err := os.MkdirAll(path, 0700); err != nil { t.Fatal(err) }
		if err := os.WriteFile(filepath.Join(path, "data"), []byte("preserve"), 0600); err != nil { t.Fatal(err) }
	}
	other := filepath.Join(root, "private/var/mobile/Library/Accounts")
	if err := os.MkdirAll(other, 0700); err != nil { t.Fatal(err) }
	if err := recoverPosterStore(root); err != nil { t.Fatal(err) }
	if _, err := os.Stat(filepath.Join(root, posterPaths[0])); err != nil { t.Fatal(err) }
	line := "BaseBoard's message: descriptors must have descriptorIdentifiers : com.apple.ClockPoster.ClockPosterExtension /PRPosterRoleAmbient/\n"
	if err := os.WriteFile(filepath.Join(home, "ikernel.log"), []byte(strings.Repeat(line, 3)), 0600); err != nil { t.Fatal(err) }
	if err := recoverPosterStore(root); err != nil { t.Fatal(err) }
	for _, rel := range posterPaths {
		path := filepath.Join(root, rel)
		if _, err := os.Stat(path); !os.IsNotExist(err) { t.Fatalf("old path still exists: %v", err) }
		raw, err := os.ReadFile(filepath.Join(home, posterBackup, filepath.Base(path), "data"))
		if err != nil || string(raw) != "preserve" { t.Fatalf("backup lost: %v", err) }
		if err := os.MkdirAll(path, 0700); err != nil { t.Fatal(err) }
	}
	if err := recoverPosterStore(root); err != nil { t.Fatal(err) }
	for _, rel := range posterPaths {
		if _, err := os.Stat(filepath.Join(root, rel)); err != nil { t.Fatal("second attempt removed new data", err) }
	}
	if _, err := os.Stat(other); err != nil { t.Fatal("account data affected", err) }
}

func TestPosterRecoveryRejectsSymlink(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "root")
	path := filepath.Join(root, posterPaths[0])
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil { t.Fatal(err) }
	outside := t.TempDir()
	if err := os.Symlink(outside, path); err != nil { t.Fatal(err) }
	line := "descriptors must have descriptorIdentifiers com.apple.ClockPoster.ClockPosterExtension /PRPosterRoleAmbient/\n"
	if err := os.WriteFile(filepath.Join(home, "ikernel.log"), []byte(strings.Repeat(line, 3)), 0600); err != nil { t.Fatal(err) }
	if err := recoverPosterStore(root); err == nil { t.Fatal("symlink accepted") }
	if _, err := os.Stat(outside); err != nil { t.Fatal(err) }
	if _, err := os.Stat(filepath.Join(home, posterBackup)); !os.IsNotExist(err) { t.Fatal("backup created before validation") }
}
