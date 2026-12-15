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

var settingsAccountPairs = []struct{ label, service string }{
	{"com.apple.akd", "com.apple.ak.auth.xpc"},
	{"com.apple.appleaccountd", "com.apple.aa.daemon.xpc"},
	{"com.apple.appleidsetupd", "com.apple.appleidsetup.xpc"},
}

func settingsAccountJobs() map[string]any {
	jobs := map[string]any{
		"core":  map[string]any{"Label": "com.apple.SpringBoard", "RunAtLoad": true},
		"other": map[string]any{"Label": "example.other", "RunAtLoad": true, "Program": "/example"},
	}
	for i, pair := range settingsAccountPairs {
		services := map[string]any{pair.service: true, "example." + pair.label: true}
		if i == 1 {
			services[pair.service] = map[string]any{"ResetAtClose": true}
		}
		jobs[pair.label+".plist"] = map[string]any{
			"Label":        pair.label,
			"MachServices": services,
			"Program":      "/usr/libexec/" + pair.label,
			"RunAtLoad":    true,
			"KeepAlive":    map[string]any{"SuccessfulExit": false},
			"LaunchEvents": map[string]any{"example.event": map[string]any{}},
		}
	}
	return jobs
}

func settingsAccountRoot(t *testing.T, product string, jobs map[string]any) (root, cache, stamp, overrides string) {
	t.Helper()
	root = t.TempDir()
	cache = filepath.Join(root, "System/Library/xpc/launchd.plist")
	stamp = filepath.Join(filepath.Dir(cache), ".launchd.pruned")
	overrides = filepath.Join(root, "private/var/db/com.apple.xpc.launchd/disabled.plist")
	write := func(path string, value any) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := writePlist(path, value); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(root, "System/Library/CoreServices/SystemVersion.plist"), map[string]any{"ProductName": product})
	write(cache+".orig", map[string]any{"LaunchDaemons": jobs})
	write(cache, map[string]any{"LaunchDaemons": map[string]any{"sentinel": map[string]any{"Label": "example.old"}}})
	write(overrides, map[string]any{"example.user": true, "com.apple.akd": true})
	if err := os.WriteFile(stamp, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return
}

func settingsAccountBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNetFixSettingsAccountMigration(t *testing.T) {
	jobs := settingsAccountJobs()
	root, cache, stamp, overrides := settingsAccountRoot(t, "iPhone OS", jobs)
	original := settingsAccountBytes(t, cache+".orig")
	var baseline, demandStamp []byte
	for pass, demand := range []bool{false, true, true, false} {
		args := []string{"-root", root}
		if demand {
			args = append(args, "-account-on-demand")
		}
		if err := jobCmd(args); err != nil {
			t.Fatalf("pass %d: %v", pass, err)
		}
		if !bytes.Equal(original, settingsAccountBytes(t, cache+".orig")) {
			t.Fatalf("pass %d: original changed", pass)
		}
		version := settingsAccountBytes(t, stamp)
		if pass == 1 {
			demandStamp = version
		}
		if demand != (string(version) != launchdPruneVersion) || demand && !bytes.Equal(version, demandStamp) {
			t.Fatalf("pass %d: unexpected stamp %q", pass, version)
		}
		var flags map[string]any
		if _, err := plist.Unmarshal(settingsAccountBytes(t, overrides), &flags); err != nil {
			t.Fatal(err)
		}
		if flags["example.user"] != true || flags["com.apple.akd"] != nil {
			t.Fatalf("pass %d: incorrect overrides", pass)
		}
		current := settingsAccountBytes(t, cache)
		if pass == 0 {
			baseline = current
		}
		var got, want map[string]any
		if _, err := plist.Unmarshal(current, &got); err != nil {
			t.Fatal(err)
		}
		if _, err := plist.Unmarshal(baseline, &want); err != nil {
			t.Fatal(err)
		}
		expected := want["LaunchDaemons"].(map[string]any)
		if !reflect.DeepEqual(expected["core"], jobs["core"]) || expected["other"] == nil {
			t.Fatal("baseline missing control jobs")
		}
		for _, pair := range settingsAccountPairs {
			key := pair.label + ".plist"
			if !reflect.DeepEqual(expected[key], jobs[key]) {
				t.Fatalf("baseline changed %s", key)
			}
			if demand {
				for _, field := range []string{"RunAtLoad", "KeepAlive", "LaunchEvents"} {
					delete(expected[key].(map[string]any), field)
				}
			}
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("pass %d: cache differs from expected launch policy", pass)
		}
	}
}

func TestNetFixSettingsAccountReject(t *testing.T) {
	check := func(t *testing.T, product string, jobs map[string]any) {
		t.Helper()
		root, cache, stamp, overrides := settingsAccountRoot(t, product, jobs)
		before := map[string][]byte{}
		for _, path := range []string{cache, cache + ".orig", stamp, overrides} {
			before[path] = settingsAccountBytes(t, path)
		}
		if err := jobCmd([]string{"-root", root, "-account-on-demand"}); err == nil {
			t.Fatal("accepted invalid account configuration")
		}
		for path, data := range before {
			if !bytes.Equal(data, settingsAccountBytes(t, path)) {
				t.Errorf("changed %s after rejection", path)
			}
		}
	}
	for _, product := range []string{"Watch OS", "macOS"} {
		t.Run(product, func(t *testing.T) { check(t, product, settingsAccountJobs()) })
	}
	for _, pair := range settingsAccountPairs {
		for _, mode := range []string{"missing", "duplicate-label", "duplicate-service", "wrong-owner", "inactive"} {
			t.Run(pair.label+"/"+mode, func(t *testing.T) {
				jobs := settingsAccountJobs()
				key := pair.label + ".plist"
				services := jobs[key].(map[string]any)["MachServices"].(map[string]any)
				switch mode {
				case "missing":
					delete(jobs, key)
				case "duplicate-label":
					jobs["extra"] = map[string]any{"Label": pair.label}
				case "duplicate-service", "wrong-owner":
					if mode == "wrong-owner" {
						delete(services, pair.service)
					}
					jobs["extra"] = map[string]any{"Label": "example.extra", "MachServices": map[string]any{pair.service: true}}
				case "inactive":
					services[pair.service] = false
				}
				check(t, "iPhone OS", jobs)
			})
		}
	}
}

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

func TestNetFixSettingsStartup(t *testing.T) {
	jobs := settingsAccountJobs()
	for _, name := range []string{"apsd", "ctkd", "adid", "fairplayd.H2"} {
		label := "com.apple." + name
		jobs[name] = map[string]any{
			"Label":            label,
			"MachServices":     map[string]any{label + ".service": true},
			"RunAtLoad":        true,
			"KeepAlive":        map[string]any{"NetworkState": true},
			"LaunchEvents":     map[string]any{"example.event": map[string]any{}},
			"ProgramArguments": []any{"/example/" + name},
		}
	}
	root, cache, stamp, overrides := settingsAccountRoot(t, "iPhone OS", jobs)
	original := settingsAccountBytes(t, cache+".orig")
	var baseline, disabled []byte
	for n, profile := range []string{"", "push", "push-media", "push-media", "providers", "push", ""} {
		if err := jobCmd([]string{"-root", root, "-settings-startup", profile}); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			baseline = settingsAccountBytes(t, cache)
			disabled = settingsAccountBytes(t, overrides)
		}
		var expected, actual, flags, flagsNow map[string]any
		for _, pair := range []struct {
			raw []byte
			dst *map[string]any
		}{{baseline, &expected}, {settingsAccountBytes(t, cache), &actual}, {disabled, &flags}, {settingsAccountBytes(t, overrides), &flagsNow}} {
			if _, err := plist.Unmarshal(pair.raw, pair.dst); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range []string{"apsd", "ctkd", "adid"} {
			if (profile == "push" || profile == "push-media") && name == "apsd" || profile == "providers" && name != "apsd" {
				expected["LaunchDaemons"].(map[string]any)[name] = jobs[name]
			}
		}
		if profile == "push-media" {
			delete(flags, mediaJob)
			expected["LaunchDaemons"].(map[string]any)["fairplayd.H2"] = map[string]any{
				"Label":            mediaJob,
				"MachServices":     map[string]any{mediaJob + ".service": true},
				"ProgramArguments": []any{"/example/fairplayd.H2"},
			}
		}
		if !reflect.DeepEqual(expected, actual) || !reflect.DeepEqual(flags, flagsNow) ||
			!bytes.Equal(original, settingsAccountBytes(t, cache+".orig")) ||
			(profile == "") != (string(settingsAccountBytes(t, stamp)) == launchdPruneVersion) {
			t.Fatalf("unexpected startup changes at step %d", n)
		}
	}
}

func TestNetFixSettingsMediaReject(t *testing.T) {
	for _, mode := range []string{"missing", "ambiguous", "disabled", "inactive"} {
		jobs := settingsAccountJobs()
		jobs["push"] = map[string]any{"Label": "com.apple.apsd", "MachServices": map[string]any{"example.push": true}}
		media := map[string]any{"Label": mediaJob, "MachServices": map[string]any{"example.media": mode != "inactive"}}
		if mode != "missing" {
			jobs["media"] = media
		}
		if mode == "ambiguous" {
			jobs["second"] = media
		}
		if mode == "disabled" {
			media["Disabled"] = true
		}
		root, cache, _, overrides := settingsAccountRoot(t, "iPhone OS", jobs)
		before := settingsAccountBytes(t, overrides)
		prior := settingsAccountBytes(t, cache)
		if err := jobCmd([]string{"-root", root, "-settings-startup", "push-media"}); err == nil ||
			!bytes.Equal(before, settingsAccountBytes(t, overrides)) || !bytes.Equal(prior, settingsAccountBytes(t, cache)) {
			t.Fatalf("unsafe media job admitted or modified overrides: %s", mode)
		}
	}
}

func TestNetFixSettingsStartupReject(t *testing.T) {
	for _, test := range []string{"absent", "duplicate", "inactive", "disabled", "shared", "unknown", "combo", "Watch OS", "macOS"} {
		t.Run(test, func(t *testing.T) {
			label := "com.apple.apsd"
			job := map[string]any{"Label": label, "MachServices": map[string]any{"example.push": true}}
			jobs := map[string]any{"push": job}
			args := []string{"-settings-startup", "push"}
			product := "iPhone OS"
			switch test {
			case "absent":
				delete(jobs, "push")
			case "duplicate":
				jobs["also"] = job
			case "inactive":
				job["MachServices"] = map[string]any{"example.push": false}
			case "disabled":
				job["Disabled"] = true
			case "shared":
				jobs["also"] = map[string]any{"Label": "other", "MachServices": job["MachServices"]}
			case "unknown":
				args[1] = "unknown"
			case "combo":
				args = append(args, "-account-on-demand")
			case "Watch OS", "macOS":
				product = test
			}
			root, cache, stamp, overrides := settingsAccountRoot(t, product, jobs)
			before := map[string][]byte{}
			for _, path := range []string{cache, cache + ".orig", stamp, overrides} {
				before[path] = settingsAccountBytes(t, path)
			}
			if err := jobCmd(append(args, "-root", root)); err == nil {
				t.Fatal("invalid configuration accepted")
			}
			for path, b := range before {
				if !bytes.Equal(b, settingsAccountBytes(t, path)) {
					t.Fatal("invalid profile modified a file")
				}
			}
		})
	}
}
