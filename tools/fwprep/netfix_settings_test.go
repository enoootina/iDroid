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

func TestNetFixSettingsSearchOwner(t *testing.T) {
	const service = "com.apple.spotlightknowledged"
	for _, owner := range []string{"com.apple.corespotlightservice", "com.apple.searchd", service + ".updater", "com.apple.bookassetd"} {
		for _, duplicate := range []bool{false, true} {
			original := map[string]any{"Label": owner, "RunAtLoad": true, "MachServices": map[string]any{service: true}}
			jobs := map[string]any{
				"actual": original,
				"decoy":  map[string]any{"Label": service, "MachServices": map[string]any{"test.unrelated": true}},
			}
			if duplicate {
				jobs["also"] = map[string]any{"Label": "com.apple.test.other", "MachServices": map[string]any{service: true}}
			}
			if err := pruneLaunchdDoc(map[string]any{"LaunchDaemons": jobs}); err != nil {
				t.Fatal(err)
			}
			want := !duplicate && owner != "com.apple.bookassetd"
			if (jobs["actual"] != nil) != want || jobs["decoy"] != nil {
				t.Fatalf("unexpected owner selection for %s (duplicate=%v)", owner, duplicate)
			}
			if want && (original["RunAtLoad"] != nil || original["MachServices"].(map[string]any)[service] != true) {
				t.Fatal("declaring job changed or left eager")
			}
		}
	}
}

func TestNetFixSettingsMigration(t *testing.T) {
	const spot = "com.apple.spotlightknowledged"
	const dmd = "com.apple.dmd"
	const screen = "com.apple.ScreenTimeAgent"
	const updater = spot + ".updater"
	for _, mode := range []string{"phone", "watch", "missing-dmd", "duplicate-label", "duplicate-service", "disabled-policy"} {
		t.Run(mode, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "root")
			cache := filepath.Join(root, "System/Library/xpc/launchd.plist")
			overrides := filepath.Join(root, "private/var/db/com.apple.xpc.launchd/disabled.plist")
			write := func(path string, value any) {
				t.Helper()
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := writePlist(path, value); err != nil {
					t.Fatal(err)
				}
			}
			raw := func(path string) []byte {
				t.Helper()
				b, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			read := func(path string) map[string]any {
				t.Helper()
				var doc map[string]any
				if _, err := plist.Unmarshal(raw(path), &doc); err != nil {
					t.Fatal(err)
				}
				return doc
			}
			if mode == "watch" {
				write(filepath.Join(root, "System/Library/CoreServices/SystemVersion.plist"), map[string]any{"ProductName": "Watch OS"})
			}
			jobs, expected := map[string]any{}, map[string]any{}
			disabled := map[string]any{"example.user": true}
			for label, service := range map[string]string{spot: spot, dmd: dmd + ".policy", screen: screen + ".private", updater: updater} {
				disabled[label] = true
				services := map[string]any{service: map[string]any{"ResetAtClose": true}}
				args := []any{"/usr/libexec/" + label}
				key := label + ".plist"
				jobs[key] = map[string]any{"Label": label, "MachServices": services, "ProgramArguments": args,
					"KeepAlive": true, "RunAtLoad": true, "LaunchEvents": map[string]any{}}
				if mode == "phone" && label != updater || mode != "watch" && label == spot {
					expected[key] = map[string]any{"Label": label, "MachServices": services, "ProgramArguments": args}
				}
			}
			switch mode {
			case "missing-dmd":
				delete(jobs, dmd+".plist")
			case "duplicate-label":
				jobs["extra"] = map[string]any{"Label": dmd}
			case "duplicate-service":
				jobs["extra"] = map[string]any{"Label": "com.apple.bookassetd", "MachServices": map[string]any{dmd + ".policy": true}}
			case "disabled-policy":
				jobs[dmd+".plist"].(map[string]any)["MachServices"] = map[string]any{dmd + ".policy": false}
			}
			write(cache+".orig", map[string]any{"LaunchDaemons": jobs})
			original := raw(cache + ".orig")
			write(cache, map[string]any{"LaunchDaemons": map[string]any{}})
			write(overrides, disabled)
			stamp := filepath.Join(filepath.Dir(cache), ".launchd.pruned")
			if err := os.WriteFile(stamp, []byte("p1-2-v12-netfix-hsa-owner10\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			for pass := 1; pass <= 2; pass++ {
				if err := jobCmd([]string{"-root", root}); err != nil {
					t.Fatal(err)
				}
				got := read(cache)["LaunchDaemons"].(map[string]any)
				flags := read(overrides)
				for label := range disabled {
					key := label + ".plist"
					if !reflect.DeepEqual(got[key], expected[key]) {
						t.Errorf("pass %d: unexpected job %s: %#v", pass, label, got[key])
					}
					_, set := flags[label]
					if expected[key] != nil && set || expected[key] == nil && flags[label] != true {
						t.Errorf("pass %d: unexpected override for %s", pass, label)
					}
				}
				if got["extra"] != nil || !bytes.Equal(raw(cache+".orig"), original) || string(raw(stamp)) != launchdPruneVersion {
					t.Fatalf("pass %d: unexpected duplicate, changed original or stale stamp", pass)
				}
			}
		})
	}
}
