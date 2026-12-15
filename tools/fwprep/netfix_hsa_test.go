// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/blacktop/go-plist"
)

func TestHSAProviderMigration(t *testing.T) {
	for _, old := range []bool{false, true} {
		name := "fresh"
		if old {
			name = "upgrade"
		}
		t.Run(name, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "root")
			xpc := filepath.Join(root, "System/Library/xpc")
			db := filepath.Join(root, "private/var/db/com.apple.xpc.launchd")
			for _, dir := range []string{xpc, db} {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			cache := filepath.Join(xpc, "launchd.plist")
			source := cache
			if old {
				source += ".orig"
				if err := writePlist(cache, map[string]any{"LaunchDaemons": map[string]any{}}); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(xpc, ".launchd.pruned"), []byte("p1-2-v12-netfix-service-owner9\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			options := map[string]any{netFixHSAService: map[string]any{"ResetAtClose": true}, "test.other": true}
			program := []any{"/usr/libexec/synthetic-provider"}
			job := map[string]any{"Label": netFixHSAJob, "MachServices": options, "UserName": "mobile",
				"ProgramArguments": program, "RunAtLoad": true, "KeepAlive": true, "LaunchEvents": map[string]any{}}
			if err := writePlist(source, map[string]any{"LaunchDaemons": map[string]any{"provider": job}}); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(source)
			if err != nil {
				t.Fatal(err)
			}
			overrides := filepath.Join(db, "disabled.plist")
			if err := writePlist(overrides, map[string]any{netFixHSAJob: true, "example.unrelated": true}); err != nil {
				t.Fatal(err)
			}
			read := func(path string) map[string]any {
				t.Helper()
				raw, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var doc map[string]any
				if _, err := plist.Unmarshal(raw, &doc); err != nil {
					t.Fatal(err)
				}
				return doc
			}
			for pass := 0; pass < 2; pass++ {
				if err := jobCmd([]string{"-root", root}); err != nil {
					t.Fatal(err)
				}
				jobs := read(cache)["LaunchDaemons"].(map[string]any)
				want := map[string]any{"Label": netFixHSAJob, "MachServices": options, "ProgramArguments": program, "UserName": "mobile"}
				if !reflect.DeepEqual(jobs["provider"], want) {
					t.Fatal("original on-demand provider was not preserved")
				}
				disabled := read(overrides)
				if _, ok := disabled[netFixHSAJob]; ok || disabled["example.unrelated"] != true {
					t.Fatal("unexpected override migration")
				}
				if raw, err := os.ReadFile(cache + ".orig"); err != nil || !bytes.Equal(raw, before) {
					t.Fatal("original changed")
				}
			}
		})
	}
}

func TestHSAProviderScope(t *testing.T) {
	for _, which := range []string{"absent", "watch", "other-owner", "duplicate-owner", "duplicate-label", "disabled-service", "disabled-job", "valid"} {
		t.Run(which, func(t *testing.T) {
			services := map[string]any{netFixHSAService: true}
			jobs := map[string]any{"target": map[string]any{"Label": netFixHSAJob, "MachServices": services}}
			switch which {
			case "absent", "other-owner":
				delete(services, netFixHSAService)
			case "disabled-job":
				jobs["target"].(map[string]any)["Disabled"] = true
			case "disabled-service":
				services[netFixHSAService] = false
			}
			if which == "other-owner" || which == "duplicate-owner" {
				jobs["provider2"] = map[string]any{"Label": "com.apple.bookassetd", "MachServices": map[string]any{netFixHSAService: true}}
			}
			if which == "duplicate-label" {
				jobs["duplicate"] = map[string]any{"Label": netFixHSAJob}
			}
			if err := pruneLaunchdDocFor(map[string]any{"LaunchDaemons": jobs}, which == "watch"); err != nil {
				t.Fatal(err)
			}
			if (jobs["target"] != nil) != (which == "valid") || jobs["provider2"] != nil || jobs["duplicate"] != nil {
				t.Fatal("unexpected provider retained or removed")
			}
		})
	}
}
