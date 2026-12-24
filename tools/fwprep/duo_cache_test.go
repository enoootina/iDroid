// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestStageDuoCache(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	data := []byte{0x41, 0x65, 0x9a, 0xff}
	for _, name := range []string{duoCacheBase, duoCacheBase + ".01", duoCacheBase + ".symbols", "dyld_shared_cache_arm64e", duoCacheBase + "_other"} {
		if err := os.WriteFile(filepath.Join(src, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := stageDuoCache(src, dst); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(dst, "duo-cache.original")
	all, err := os.ReadDir(output)
	if err != nil || len(all) != 3 {
		t.Fatalf("unexpected staged set: %v, %v", all, err)
	}
	for _, name := range []string{duoCacheBase, duoCacheBase + ".01", duoCacheBase + ".symbols"} {
		b, err := os.ReadFile(filepath.Join(output, name))
		if err != nil || !bytes.Equal(b, data) {
			t.Fatalf("%s changed: %v", name, err)
		}
		if belongsToCache(name, "dyld_shared_cache_arm64e") || discardCacheFile(name) {
			t.Fatalf("legacy path selected %s", name)
		}
	}
	if err := stageDuoCache(src, dst); err == nil {
		t.Fatal("existing destination was replaced")
	}
}

func TestIncompleteDuoCacheNotPublished(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	if err := stageDuoCache(src, dst); err == nil {
		t.Fatal("missing main cache accepted")
	}
	if err := os.WriteFile(filepath.Join(src, duoCacheBase), []byte("main"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(duoCacheBase, filepath.Join(src, duoCacheBase+".01")); err != nil {
		t.Fatal(err)
	}
	if err := stageDuoCache(src, dst); err == nil {
		t.Fatal("symbolic link accepted")
	}
	if all, err := os.ReadDir(dst); err != nil || len(all) != 0 {
		t.Fatalf("partial files left: %v, %v", all, err)
	}
}

func TestPhonePreparationLeavesSiblingDuoFilesIntact(t *testing.T) {
	dir := t.TempDir()
	data := []byte("unchanged Duo test data")
	for _, name := range []string{duoCacheBase, duoCacheBase + ".01", duoCacheBase + ".symbols"} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	phoneSymbols := filepath.Join(dir, "dyld_shared_cache_arm64e.symbols")
	if err := os.WriteFile(phoneSymbols, []byte("phone symbols"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := prepareCache(dir, Options{}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(phoneSymbols); !os.IsNotExist(err) {
		t.Fatalf("unexpected phone companion status: %v", err)
	}
	for _, name := range []string{duoCacheBase, duoCacheBase + ".01", duoCacheBase + ".symbols"} {
		got, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("phone preparation touched %s: %v", name, err)
		}
	}
}

func TestDuoTrustCacheStage(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(src, duoCacheBase), []byte("main"), 0600); err != nil {
		t.Fatal(err)
	}
	const name = "141-28400-104.dmg.aea.trustcache"
	path := filepath.Join(t.TempDir(), "system.im4p")
	if err := stageDuoCache(src, dst, path); err == nil {
		t.Fatal("missing metadata accepted")
	}
	data := bytes.Repeat([]byte{0x5a}, 3191)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := stageDuoCache(src, dst, path); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "duo-cache.original", name))
	if err != nil || !bytes.Equal(data, got) {
		t.Fatalf("staging changed trust cache: %v", err)
	}
}
