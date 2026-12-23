// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/blacktop/go-plist"
)

func TestOrbitRestoresAccountEndpoints(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "System/Library/xpc")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	encode := func(jobs map[string]any) []byte {
		t.Helper()
		data, err := plist.Marshal(map[string]any{"LaunchDaemons": jobs, "Other": true}, plist.BinaryFormat)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	const ad = "com.apple.adid"
	const ak = "com.apple.akd"
	stock := encode(map[string]any{
		ad: map[string]any{"Label": ad, "MachServices": map[string]any{ad: true}, "KeepAlive": true},
		ak: map[string]any{"Label": ak, "MachServices": map[string]any{"missing": true, "off": true}},
		"agent": map[string]any{"Label": "com.apple.AuthenticationServicesCore.AuthenticationServicesAgent",
			"Program": "/System/Cryptexes/App/usr/libexec/AuthenticationServicesAgent"},
		"disabled": map[string]any{"Label": "com.apple.ctkd", "Disabled": true},
	})
	write("launchd.plist.orig", stock)
	write(".launchd.pruned", []byte(launchdPruneStamp(root)))
	path := filepath.Join(dir, "launchd.plist")
	broken := encode(map[string]any{
		ak: map[string]any{"Label": ak, "MachServices": map[string]any{"off": false, "local": true}},
		"extra": map[string]any{"Label": "local"},
	})
	for round := 0; round < 2; round++ {
		if err := writeLaunchdCache(path, broken); err != nil {
			t.Fatal(err)
		}
		if err := pruneLaunchdCache(root); err != nil {
			t.Fatal(err)
		}
		jobs, ok := binaryLaunchdJobs(path)
		if !ok || jobs[ad] == nil || jobs["extra"] == nil || jobs["agent"] != nil || jobs["disabled"] != nil {
			t.Fatal("account job missing or unexpected service restored")
		}
		if jobs[ad].(map[string]any)["KeepAlive"] != nil {
			t.Fatal("restored a background loop")
		}
		ms := jobs[ak].(map[string]any)["MachServices"].(map[string]any)
		if ms["missing"] != true || ms["off"] != false || ms["local"] != true {
			t.Fatal("incorrect endpoint merge")
		}
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := pruneLaunchdCache(root); err != nil {
			t.Fatal(err)
		}
		if after, err := os.Stat(path); err != nil || !os.SameFile(st, after) {
			t.Fatal("healthy cache rewritten")
		}
	}
	if data, err := os.ReadFile(path+".orig"); err != nil || !bytes.Equal(data, stock) {
		t.Fatal("original changed")
	}
}

func TestOrbitIncompleteAuthAgent(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, appCryptexSentinel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if hasAppCryptex(root) {
		t.Fatal("empty AuthenticationServicesAgent marked ready")
	}
	if err := os.WriteFile(p, []byte("macho"), 0o755); err != nil || !hasAppCryptex(root) {
		t.Fatal("completed installation not detected")
	}
}
