// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/blacktop/go-plist"
)

func TestOrbitIOSAccountMigration(t *testing.T) {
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
	jobs := map[string]any{}
	for _, label := range []string{"com.apple.mobileactivationd", "com.apple.securityd", "com.apple.mobile.keybagd", "com.apple.devicecheckd", "com.apple.cloudd", "com.apple.apsd"} {
		jobs[label] = map[string]any{"Label": label, "MachServices": map[string]any{label: true},
			"KeepAlive": true, "LaunchEvents": map[string]any{"event": true},
			"RunAtLoad": true, "StartInterval": 30, "StartCalendarInterval": map[string]any{"Hour": 3}}
	}
	orig, err := plist.Marshal(map[string]any{"LaunchDaemons": jobs}, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	write("launchd.plist.orig", orig)
	write(".launchd.pruned", []byte("p1-2-v39-noapp\n"))
	for pass := 0; pass < 2; pass++ {
		if err := pruneLaunchdCache(root); err != nil {
			t.Fatal(err)
		}
		live, ok := binaryLaunchdJobs(filepath.Join(dir, "launchd.plist"))
		if !ok {
			t.Fatal("invalid output")
		}
		for label := range jobs {
			job, ok := live[label].(map[string]any)
			if !ok || job["MachServices"] == nil {
				t.Fatalf("missing endpoint %s", label)
			}
			switch label {
			case "com.apple.mobileactivationd", "com.apple.securityd", "com.apple.mobile.keybagd":
				if job["KeepAlive"] != true || job["LaunchEvents"] == nil || job["RunAtLoad"] != true {
					t.Fatalf("lost firmware settings %s", label)
				}
			default:
				if job["KeepAlive"] != nil || job["LaunchEvents"] != nil || job["StartInterval"] != nil ||
					job["StartCalendarInterval"] != nil || (job["RunAtLoad"] == true) != (label == "com.apple.apsd") {
					t.Fatalf("wrong schedule %s", label)
				}
			}
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "launchd.plist.orig")); err != nil || !bytes.Equal(b, orig) {
		t.Fatal("firmware source changed")
	}
	db := t.TempDir()
	for _, platform := range []string{"tv", "phone", "watch", "phone"} {
		if err := disablePlatformDaemons(db, platform == "watch", platform == "tv", nil); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(db, "disabled.plist"))
		if err != nil {
			t.Fatal(err)
		}
		var disabled map[string]any
		if _, err := plist.Unmarshal(b, &disabled); err != nil {
			t.Fatal(err)
		}
		if (disabled["com.apple.devicecheckd"] == true) != (platform != "phone") {
			t.Fatal(platform)
		}
	}
}
