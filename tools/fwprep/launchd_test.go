// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/blacktop/go-plist"
)

func TestEnsureOwnJobs(t *testing.T) {
	root := t.TempDir()
	xpc := filepath.Join(root, "System/Library/xpc")
	if err := os.MkdirAll(xpc, 0o755); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(xpc, "launchd.plist")
	firmware := map[string]any{"Label": "com.apple.lsd", "Program": "/usr/libexec/lsd"}
	if err := writePlist(cache, map[string]any{"LaunchDaemons": map[string]any{
		"/System/Library/LaunchDaemons/com.apple.lsd.plist": firmware}}); err != nil {
		t.Fatal(err)
	}
	if err := ensureOwnJobs(root); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(cache)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	lds := doc["LaunchDaemons"].(map[string]any)
	if !reflect.DeepEqual(lds[installerJobKey], installerJob()) {
		t.Errorf("installer job = %#v", lds[installerJobKey])
	}
	if !reflect.DeepEqual(lds["/System/Library/LaunchDaemons/com.apple.lsd.plist"], firmware) {
		t.Errorf("firmware job changed: %#v", lds["/System/Library/LaunchDaemons/com.apple.lsd.plist"])
	}

	// Once there, the cache is left as it is.
	st, _ := os.Stat(cache)
	if err := os.Chtimes(cache, st.ModTime().Add(-3600e9), st.ModTime().Add(-3600e9)); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(cache)
	if err := ensureOwnJobs(root); err != nil {
		t.Fatal(err)
	}
	after, _ := os.Stat(cache)
	if !after.ModTime().Equal(before.ModTime()) {
		t.Error("the cache was written again")
	}
}

func TestEnsureOwnJobsNoCache(t *testing.T) {
	if err := ensureOwnJobs(t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

func TestDNSJob(t *testing.T) {
	root := t.TempDir()
	cache := filepath.Join(root, "System/Library/xpc/launchd.plist")
	daemon := filepath.Join(root, "usr/libexec/idroid-dns")
	for _, file := range []string{cache, daemon} {
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const service = "com.apple.dnssd.service"
	const control = "com.apple.mDNSResponder.control"
	mdns := map[string]any{"MachServices": map[string]any{service: true, control: true}}
	if err := writePlist(cache, map[string]any{"LaunchDaemons": map[string]any{mdnsJobKey: mdns}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(daemon, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, installed := range []bool{true, true, false} {
		if !installed {
			if err := os.Remove(daemon); err != nil {
				t.Fatal(err)
			}
		}
		if err := ensureOwnJobs(root); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(cache)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if _, err := plist.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		jobs := doc["LaunchDaemons"].(map[string]any)
		services := jobs[mdnsJobKey].(map[string]any)["MachServices"].(map[string]any)
		job, ok := jobs[dnsJobKey].(map[string]any)
		if ok != installed || services[control] != true || (services[service] == true) == installed {
			t.Fatalf("installed=%t: DNS job %#v, mDNS services %#v", installed, job, services)
		}
		if installed && job["MachServices"].(map[string]any)[service] != true {
			t.Fatal("bridge did not claim DNS-SD")
		}
		if installed && (job["RunAtLoad"] != true || job["KeepAlive"] != true) {
			t.Fatalf("bridge does not start with the system: %#v", job)
		}
	}
}

// `fwprep job` restores previously pruned jobs and extensions without a firmware install.
// v7 predates eager chronod, and v10 still disabled photoanalysisd.
func TestJobRepruneOldRoot(t *testing.T) {
	for _, stamp := range []string{"p1-2-v3\n", "p1-2-v7\n", "p1-2-v10\n", ""} {
		repruneOldRoot(t, stamp)
	}
}

// pruneLaunchdCache alone, as a failure after it would leave the cache: iDroid's jobs are in it.
func TestPruneKeepsOwnJobs(t *testing.T) {
	root := t.TempDir()
	xpc := filepath.Join(root, "System/Library/xpc")
	if err := os.MkdirAll(xpc, 0o755); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(xpc, "launchd.plist")
	if err := writePlist(cache, map[string]any{"LaunchDaemons": map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	if err := pruneLaunchdCache(root); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	raw, _ := os.ReadFile(cache)
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["LaunchDaemons"].(map[string]any)[installerJobKey] == nil {
		t.Error("installer job missing after prune")
	}
}

func repruneOldRoot(t *testing.T, stamp string) {
	root := t.TempDir()
	xpc := filepath.Join(root, "System/Library/xpc")
	db := filepath.Join(root, "private/var/db/com.apple.xpc.launchd")
	for _, d := range []string{xpc, db} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const chronodKey = "/System/Library/LaunchDaemons/com.apple.chronod.plist"
	const photoKey = "/System/Library/LaunchDaemons/com.apple.photoanalysisd.plist"
	photoServices := map[string]any{"com.example.photos": true}
	const poster = "/System/Library/ExtensionKit/Extensions/CollectionsPoster.appex"
	cache := filepath.Join(xpc, "launchd.plist")
	if err := writePlist(cache+".orig", map[string]any{
		"LaunchDaemons": map[string]any{
			chronodKey: map[string]any{
				"Label": "com.apple.chronod", "RunAtLoad": true,
				"MachServices": map[string]any{"com.apple.chronoservices": true}},
			photoKey: map[string]any{
				"Label": "com.apple.photoanalysisd", "MachServices": photoServices,
				"RunAtLoad": true, "KeepAlive": true, "LaunchEvents": map[string]any{}},
		},
		"AppExtensions": map[string]any{poster: map[string]any{}},
	}); err != nil {
		t.Fatal(err)
	}
	// As the older prune left it.
	if err := writePlist(cache, map[string]any{"LaunchDaemons": map[string]any{}, "AppExtensions": map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	if stamp != "" {
		if err := os.WriteFile(filepath.Join(xpc, ".launchd.pruned"), []byte(stamp), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := writePlist(filepath.Join(db, "disabled.plist"), map[string]any{
		"com.apple.chronod": true, "com.apple.photoanalysisd": true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := jobCmd([]string{"-root", root}); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	raw, _ := os.ReadFile(cache)
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	jobs := doc["LaunchDaemons"].(map[string]any)
	job, ok := jobs[chronodKey].(map[string]any)
	if !ok || job["RunAtLoad"] != true || job["MachServices"] == nil {
		t.Errorf("chronod job = %#v, want its RunAtLoad kept and its Mach service", job)
	}
	if !reflect.DeepEqual(jobs[photoKey], map[string]any{"Label": "com.apple.photoanalysisd", "MachServices": photoServices}) {
		t.Errorf("photoanalysisd job = %#v, want its Mach services only on demand", jobs[photoKey])
	}
	if jobs[installerJobKey] == nil {
		t.Error("installer job missing")
	}
	if _, ok := doc["AppExtensions"].(map[string]any)[poster]; !ok {
		t.Error("poster extension still pruned")
	}
	var disabled map[string]any
	raw, _ = os.ReadFile(filepath.Join(db, "disabled.plist"))
	if _, err := plist.Unmarshal(raw, &disabled); err != nil {
		t.Fatal(err)
	}
	if _, ok := disabled["com.apple.chronod"]; ok {
		t.Error("chronod still in disabled.plist")
	}
	if _, ok := disabled["com.apple.photoanalysisd"]; ok {
		t.Error("photoanalysisd still in disabled.plist")
	}
	if b, _ := os.ReadFile(filepath.Join(xpc, ".launchd.pruned")); string(b) != launchdPruneVersion {
		t.Errorf("stamp = %q", b)
	}
}

// disableDaemons writes via temp+rename, so a failing update leaves existing overrides intact.
func TestDisableDaemonsPreservesExistingOnFailure(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory write permissions")
	}
	db := filepath.Join(t.TempDir(), "com.apple.xpc.launchd")
	if err := os.MkdirAll(db, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(db, "disabled.plist")
	if err := writePlist(path, map[string]any{
		"com.apple.chronod": true,
		"com.example.kept":  true,
	}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(db, 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(db, 0o755)

	if err := disableDaemons(db, false); err == nil {
		t.Fatal("expected error writing into read-only directory")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Errorf("disabled.plist was modified on failed write")
	}
	if _, err := os.Stat(filepath.Join(db, "disabled.migrated")); !os.IsNotExist(err) {
		t.Errorf("disabled.migrated created despite failed write: %v", err)
	}
}

// A watch's root gets its cache's patches of this version once; a phone's root is left alone,
// and so is a watch's root that has no cache yet.
func TestWatchCachePatchesAreRefreshedOnce(t *testing.T) {
	mk := func(product string, cache bool) string {
		root := t.TempDir()
		cs := filepath.Join(root, "System/Library/CoreServices")
		if err := os.MkdirAll(cs, 0o755); err != nil {
			t.Fatal(err)
		}
		b, err := plist.Marshal(map[string]any{"ProductName": product}, plist.XMLFormat)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cs, "SystemVersion.plist"), b, 0o644); err != nil {
			t.Fatal(err)
		}
		if cache {
			dir := filepath.Join(root, "System/Library/Caches/com.apple.dyld")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			// Not a cache's header: patchCache leaves such a file alone.
			if err := os.WriteFile(filepath.Join(dir, "dyld_shared_cache_arm64e"), make([]byte, 4096), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return root
	}
	stamp := func(root string) string {
		b, _ := os.ReadFile(filepath.Join(root, "System/Library/Caches/idroid/cache-patches.version"))
		return string(b)
	}
	for _, c := range []struct {
		product string
		cache   bool
		want    string
	}{
		{"iPhone OS", true, ""},
		{"Watch OS", false, ""},
		{"Watch OS", true, watchCachePatchVersion},
	} {
		root := mk(c.product, c.cache)
		for i := 0; i < 2; i++ {
			if err := refreshWatchCachePatches(root); err != nil {
				t.Fatalf("%s cache=%v: %v", c.product, c.cache, err)
			}
		}
		if got := stamp(root); got != c.want {
			t.Errorf("%s cache=%v: stamp %q, want %q", c.product, c.cache, got, c.want)
		}
	}

	// macOS roots refresh cache patches under System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld.
	for _, hasCache := range []bool{false, true} {
		root := mk("macOS", false)
		if hasCache {
			dir := filepath.Join(root, "System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld")
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "dyld_shared_cache_arm64e"), make([]byte, 4096), 0o555); err != nil {
				t.Fatal(err)
			}
		}
		for i := 0; i < 2; i++ {
			if err := refreshMacCachePatches(root); err != nil {
				t.Fatalf("macOS cache=%v: %v", hasCache, err)
			}
		}
		want := ""
		if hasCache {
			want = macCachePatchVersion
		}
		if got := stamp(root); got != want {
			t.Errorf("macOS cache=%v: stamp %q, want %q", hasCache, got, want)
		}
	}
}

// What a cache's patches replaced is kept beside it, for the cache it was taken from; a word
// kept by an earlier run stays, and a cache without a list of its own keeps nothing.
func TestReplacedWordsAreKeptBesideTheCache(t *testing.T) {
	dir := t.TempDir()
	set := func(uuid string, words map[uint64]uint32) {
		replaced.Lock()
		replaced.uuid, replaced.words = uuid, words
		replaced.Unlock()
	}
	read := func() string {
		b, _ := os.ReadFile(filepath.Join(dir, restoreFile))
		return string(b)
	}
	defer set("", map[uint64]uint32{})

	set("", map[uint64]uint32{0x1000: 1})
	if err := saveReplaced(dir); err != nil || read() != "" {
		t.Fatalf("a cache without a list of its own: %v, %q", err, read())
	}
	set("aa", map[uint64]uint32{0x2000: 0x22, 0x1000: 0x11})
	if err := saveReplaced(dir); err != nil {
		t.Fatal(err)
	}
	if got, want := read(), "uuid aa\n1000 00000011\n2000 00000022\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// A later run that patches one more place, and finds 0x1000 already patched by itself.
	set("aa", map[uint64]uint32{0x3000: 0x33})
	if err := saveReplaced(dir); err != nil {
		t.Fatal(err)
	}
	if got, want := read(), "uuid aa\n1000 00000011\n2000 00000022\n3000 00000033\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	// The same address again: the file's word is the firmware's and stays.
	set("aa", map[uint64]uint32{0x1000: 0x99})
	if err := saveReplaced(dir); err != nil {
		t.Fatal(err)
	}
	if got, want := read(), "uuid aa\n1000 00000011\n2000 00000022\n3000 00000033\n"; got != want {
		t.Fatalf("the kept word was replaced: %q", got)
	}
	// Another cache in the same place: its words alone.
	set("bb", map[uint64]uint32{0x1000: 0x44})
	if err := saveReplaced(dir); err != nil {
		t.Fatal(err)
	}
	if got, want := read(), "uuid bb\n1000 00000044\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// The second file has the replaced words that are not the window server's, for a GPU that
// draws for the apps alone; a cache without a list of its own, or without the first file,
// gets none.
func TestTheAppsRestoreFileLeavesOutTheWindowServer(t *testing.T) {
	dir := t.TempDir()
	read := func() string {
		b, _ := os.ReadFile(filepath.Join(dir, appsRestoreFile))
		return string(b)
	}
	if err := saveAppsRestore(dir); err != nil || read() != "" {
		t.Fatalf("without the first file: %v, %q", err, read())
	}
	const uuid = "uuid 5d2c3c24243038ad87c8de1e45cab89c\n"
	all := uuid + "183aca964 00000001\n183e08b14 00000002\n183e08b18 00000003\n1c3c03cfc 00000004\n"
	if err := os.WriteFile(filepath.Join(dir, restoreFile), []byte(all), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := saveAppsRestore(dir); err != nil {
		t.Fatal(err)
	}
	if got, want := read(), uuid+"1c3c03cfc 00000004\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	other := t.TempDir()
	if err := os.WriteFile(filepath.Join(other, restoreFile), []byte("uuid aa\n1000 00000011\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := saveAppsRestore(other); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(other, appsRestoreFile)); err == nil {
		t.Fatal("a cache without a list of its own got the second file")
	}
}

// What a fresh preparation and a run of the patches alone both end with: the words this run
// replaced go to the first file, and the second is made from it in the same step.
func TestBothRestoreFilesAreWrittenTogether(t *testing.T) {
	const uuid = "5d2c3c24243038ad87c8de1e45cab89c"
	if _, ok := patchesByCache[uuid]; !ok {
		t.Fatalf("no patches listed for %s", uuid)
	}
	replaced.Lock()
	oldUUID, oldWords := replaced.uuid, replaced.words
	replaced.uuid, replaced.words = uuid, map[uint64]uint32{0x183aca964: 1, 0x1c3c03cfc: 4}
	replaced.Unlock()
	defer func() {
		replaced.Lock()
		replaced.uuid, replaced.words = oldUUID, oldWords
		replaced.Unlock()
	}()
	dir := t.TempDir()
	if err := saveRestoreFiles(dir); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(filepath.Join(dir, restoreFile))
	if got, want := string(first), "uuid "+uuid+"\n183aca964 00000001\n1c3c03cfc 00000004\n"; got != want {
		t.Fatalf("the first file: got %q, want %q", got, want)
	}
	second, _ := os.ReadFile(filepath.Join(dir, appsRestoreFile))
	if got, want := string(second), "uuid "+uuid+"\n1c3c03cfc 00000004\n"; got != want {
		t.Fatalf("the second file: got %q, want %q", got, want)
	}
}

// locationd, back on for the phone's motion sensors, stays off on a watch, which has none.
func TestLocationdIsThePhonesAlone(t *testing.T) {
	for _, watch := range []bool{false, true} {
		db := filepath.Join(t.TempDir(), "com.apple.xpc.launchd")
		if err := disableDaemons(db, watch); err != nil {
			t.Fatal(err)
		}
		var disabled map[string]any
		raw, err := os.ReadFile(filepath.Join(db, "disabled.plist"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := plist.Unmarshal(raw, &disabled); err != nil {
			t.Fatal(err)
		}
		if _, off := disabled["com.apple.locationd"]; off != watch {
			t.Errorf("watch %t: locationd disabled %t", watch, off)
		}
	}
}

// sharingd is not disabled: it serves the share sheet's activity list, and an old root that
// has it disabled gets it back.
func TestSharingdServesTheShareSheet(t *testing.T) {
	for _, l := range launchdDisabledLabels {
		if l == "com.apple.sharingd" {
			t.Fatal("sharingd is in launchdDisabledLabels")
		}
	}
	db := filepath.Join(t.TempDir(), "com.apple.xpc.launchd")
	if err := os.MkdirAll(db, 0o755); err != nil {
		t.Fatal(err)
	}
	old, err := plist.MarshalIndent(map[string]any{"com.apple.sharingd": true}, plist.XMLFormat, "\t")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(db, "disabled.plist"), old, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := disableDaemons(db, false); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(db, "disabled.plist"))
	if err != nil {
		t.Fatal(err)
	}
	var disabled map[string]any
	if _, err := plist.Unmarshal(raw, &disabled); err != nil {
		t.Fatal(err)
	}
	if _, off := disabled["com.apple.sharingd"]; off {
		t.Error("sharingd still disabled on a root that had it so")
	}
}

// Migrate the previous mobile profile. Only the three eager triggers may change.
func TestNetFixAccountJobsMigration(t *testing.T) {
	root := t.TempDir()
	xpc := filepath.Join(root, "System/Library/xpc")
	db := filepath.Join(root, "private/var/db/com.apple.xpc.launchd")
	for _, dir := range []string{xpc, db} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	labels := []string{
		"com.apple.akd", "com.apple.appleaccountd", "com.apple.appleidsetupd",
		"com.apple.apsd", "com.apple.cdpd", "com.apple.adid", "com.apple.ctkd",
		"com.apple.identityservicesd", "com.apple.followupd", "com.apple.cloudd",
		"com.apple.syncdefaultsd", "com.apple.findmy.findmylocated",
		"com.apple.icloud.findmydeviced", "com.apple.icloud.searchpartyd",
	}
	jobs := map[string]any{}
	disabled := map[string]any{"com.apple.bookassetd": true, "com.example.userDisabled": true}
	for _, label := range labels {
		key := "/System/Library/LaunchDaemons/" + label + ".plist"
		jobs[key] = map[string]any{
			"Label": label, "RunAtLoad": true, "KeepAlive": true,
			"LaunchEvents": map[string]any{"example": true},
			"Program":      "/usr/libexec/test",
			"MachServices": map[string]any{label + ".test": true},
		}
		disabled[label] = true
	}
	cache := filepath.Join(xpc, "launchd.plist")
	if err := writePlist(cache+".orig", map[string]any{"LaunchDaemons": jobs}); err != nil {
		t.Fatal(err)
	}
	if err := writePlist(cache, map[string]any{"LaunchDaemons": map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(xpc, ".launchd.pruned"), []byte("p1-2-v12-netfix-mobile-hsa13\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePlist(filepath.Join(db, "disabled.plist"), disabled); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := jobCmd([]string{"-root", root}); err != nil {
			t.Fatal(err)
		}
	}
	var doc map[string]any
	raw, err := os.ReadFile(cache)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	got := doc["LaunchDaemons"].(map[string]any)
	for key, original := range jobs {
		want := original.(map[string]any)
		for _, trigger := range []string{"RunAtLoad", "KeepAlive", "LaunchEvents"} {
			delete(want, trigger)
		}
		if !reflect.DeepEqual(got[key], want) {
			t.Errorf("unexpected on-demand account job: %s: %#v", key, got[key])
		}
	}
	raw, err = os.ReadFile(filepath.Join(db, "disabled.plist"))
	if err != nil {
		t.Fatal(err)
	}
	var overrides map[string]any
	if _, err := plist.Unmarshal(raw, &overrides); err != nil {
		t.Fatal(err)
	}
	for _, label := range labels {
		if _, ok := overrides[label]; ok {
			t.Errorf("%s remains disabled", label)
		}
	}
	for _, label := range []string{"com.apple.bookassetd", "com.example.userDisabled"} {
		if overrides[label] != true {
			t.Errorf("unrelated override changed: %s", label)
		}
	}
}

func TestNetFixAccountJobsWatchPolicy(t *testing.T) {
	jobs := map[string]any{}
	for _, label := range []string{"com.apple.akd", "com.apple.appleaccountd", "com.apple.appleidsetupd",
		"com.apple.findmy.findmylocated", "com.apple.icloud.findmydeviced", "com.apple.icloud.searchpartyd"} {
		jobs[label] = map[string]any{"Label": label, "RunAtLoad": true}
	}
	if err := pruneLaunchdDocFor(map[string]any{"LaunchDaemons": jobs}, true); err != nil {
		t.Fatal(err)
	}
	if len(jobs) != 3 {
		t.Fatalf("unexpected watch job count %d", len(jobs))
	}
	for _, label := range []string{"com.apple.akd", "com.apple.appleaccountd", "com.apple.appleidsetupd"} {
		if job, ok := jobs[label].(map[string]any); !ok || job["RunAtLoad"] != true {
			t.Errorf("watch activation changed for %s", label)
		}
	}
}

// A previously prepared root must restore the real store jobs and remove the
// persistent disables. Store jobs retain MachServices but start on demand.
func TestNetFixStoreAndIntentJobsMigration(t *testing.T) {
	for _, stamp := range []string{"p1-2-v11-netfix-auth1\n", "p1-2-v11-netfix-store1\n", "p1-2-v12-netfix-idle1\n", "p1-2-v12-netfix-push1\n", "p1-2-v12-netfix-cdp1\n", "p1-2-v12-netfix-adid1\n", "p1-2-v12-netfix-auth-deps2\n", "p1-2-v12-netfix-stability3\n", "p1-2-v12-netfix-cloud-deps5\n", "p1-2-v12-netfix-service-deps6\n", "p1-2-v12-netfix-socket-deps7\n", "p1-2-v12-netfix-ipc-deps8\n"} {
		t.Run(stamp[:len(stamp)-1], func(t *testing.T) { testNetFixStoreAndIntentJobsMigration(t, stamp) })
	}
}

func testNetFixStoreAndIntentJobsMigration(t *testing.T, stamp string) {
	root := t.TempDir()
	xpc := filepath.Join(root, "System/Library/xpc")
	db := filepath.Join(root, "private/var/db/com.apple.xpc.launchd")
	for _, dir := range []string{xpc, db} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	labels := []string{"com.apple.amsaccountsd", "com.apple.appstored", "com.apple.itunesstored", "com.apple.jetpackassetd",
		"com.apple.siriactionsd", "com.apple.linkd", "com.apple.apsd", "com.apple.cdpd", "com.apple.adid",
		"com.apple.ctkd", "com.apple.identityservicesd", "com.apple.followupd", "com.apple.duetexpertd", "com.apple.mobileassetd", "com.apple.cloudd", "com.apple.amsengagementd",
		"com.apple.familycircled", "com.apple.transparencyd", "com.apple.networkserviceproxy", "com.apple.syncdefaultsd",
		"com.apple.biomed", "com.apple.spotlight.IndexAgent", "com.apple.StatusKitAgent"}
	jobs, expected := map[string]any{}, map[string]any{}
	disabled := map[string]any{"com.apple.bookassetd": true, "com.apple.devicecheckd": true, "com.example.userDisabled": true}
	for _, label := range labels {
		key := "/System/Library/LaunchDaemons/" + label + ".plist"
		services := map[string]any{label + ".test": true}
		switch label {
		case "com.apple.ctkd":
			services["com.apple.ctkd.token-client"] = true
		case "com.apple.identityservicesd":
			services["com.apple.identityservicesd.embedded.auth"] = true
		case "com.apple.followupd":
			services["com.apple.corefollowup.agent"] = true
		case "com.apple.cloudd":
			services["com.apple.cloudd"] = true
		case "com.apple.amsengagementd":
			services["com.apple.xpc.amsengagementd"] = true
		case "com.apple.familycircled":
			services["com.apple.familycircle.agent"] = true
		case "com.apple.transparencyd":
			services["com.apple.transparencyd"] = true
		case "com.apple.networkserviceproxy":
			services["com.apple.networkserviceproxy.fetch-token"] = true
		case "com.apple.syncdefaultsd":
			services["com.apple.kvsd"] = true
		case "com.apple.biomed":
			services["com.apple.biome.access.user"] = true
		case "com.apple.StatusKitAgent":
			services["com.apple.StatusKit.publish"] = true
		}
		jobs[key] = map[string]any{
			"Label": label, "RunAtLoad": true, "KeepAlive": true,
			"MachServices": services, "ProgramArguments": []any{"/usr/libexec/" + label},
		}
		expected[key] = map[string]any{
			"Label": label, "MachServices": services, "ProgramArguments": []any{"/usr/libexec/" + label},
		}
		disabled[label] = true
	}
	cache := filepath.Join(xpc, "launchd.plist")
	if err := writePlist(cache+".orig", map[string]any{"LaunchDaemons": jobs}); err != nil {
		t.Fatal(err)
	}
	if err := writePlist(cache, map[string]any{"LaunchDaemons": map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(xpc, ".launchd.pruned"), []byte(stamp), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writePlist(filepath.Join(db, "disabled.plist"), disabled); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := jobCmd([]string{"-root", root}); err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		raw, err := os.ReadFile(cache)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := plist.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		got := doc["LaunchDaemons"].(map[string]any)
		for key, want := range expected {
			if !reflect.DeepEqual(got[key], want) {
				t.Errorf("store or intent job not restored on demand: %s: %#v", key, got[key])
			}
		}
		raw, err = os.ReadFile(filepath.Join(db, "disabled.plist"))
		if err != nil {
			t.Fatal(err)
		}
		var overrides map[string]any
		if _, err := plist.Unmarshal(raw, &overrides); err != nil {
			t.Fatal(err)
		}
		for _, label := range labels {
			if _, ok := overrides[label]; ok {
				t.Errorf("%s remains disabled", label)
			}
		}
		for _, label := range []string{"com.apple.bookassetd", "com.apple.devicecheckd", "com.example.userDisabled"} {
			if overrides[label] != true {
				t.Errorf("unrelated override changed: %s", label)
			}
		}
	}
}

// Synthetic ownership deliberately differs from the service's name; this is
// not a claim about a particular firmware's label. Only a known forced-disable
// is removed, and the original job, its service options and other overrides stay.
func TestNetFixIndexServiceOwnerMigration(t *testing.T) {
	for _, owner := range []string{"com.apple.searchd", "com.apple.test.indexowner"} {
		t.Run(owner, func(t *testing.T) {
			root := t.TempDir()
			xpc := filepath.Join(root, "System/Library/xpc")
			db := filepath.Join(root, "private/var/db/com.apple.xpc.launchd")
			for _, dir := range []string{xpc, db} {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			cache := filepath.Join(xpc, "launchd.plist")
			key := "/System/Library/LaunchDaemons/owner.plist"
			services := map[string]any{netFixIndexService: map[string]any{"ResetAtClose": true}}
			job := map[string]any{"Label": owner, "MachServices": services,
				"ProgramArguments": []any{"/usr/libexec/synthetic-index"}, "UserName": "mobile",
				"RunAtLoad": true, "KeepAlive": true, "LaunchEvents": map[string]any{}}
			original := map[string]any{"LaunchDaemons": map[string]any{
				key: job,
				"decoy": map[string]any{"Label": netFixIndexService,
					"MachServices": map[string]any{"com.apple.test.not-the-index": true}},
				"unrelated": map[string]any{"Label": "com.apple.bookassetd"},
			}}
			if err := writePlist(cache+".orig", original); err != nil {
				t.Fatal(err)
			}
			originalBytes, _ := os.ReadFile(cache + ".orig")
			if err := writePlist(cache, map[string]any{"LaunchDaemons": map[string]any{}}); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(xpc, ".launchd.pruned"), []byte("p1-2-v12-netfix-ipc-deps8\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := writePlist(filepath.Join(db, "disabled.plist"), map[string]any{
				owner: true, "com.apple.bookassetd": true, "com.example.userDisabled": true,
			}); err != nil {
				t.Fatal(err)
			}
			expected := map[string]any{}
			for k, v := range job {
				if k != "RunAtLoad" && k != "KeepAlive" && k != "LaunchEvents" {
					expected[k] = v
				}
			}
			for run := 0; run < 2; run++ {
				if err := jobCmd([]string{"-root", root}); err != nil {
					t.Fatal(err)
				}
				var doc, disabled map[string]any
				raw, _ := os.ReadFile(cache)
				if _, err := plist.Unmarshal(raw, &doc); err != nil {
					t.Fatal(err)
				}
				jobs := doc["LaunchDaemons"].(map[string]any)
				if !reflect.DeepEqual(jobs[key], expected) || jobs["unrelated"] != nil {
					t.Fatalf("wrong original service owner migration: %#v", jobs)
				}
				raw, _ = os.ReadFile(filepath.Join(db, "disabled.plist"))
				if _, err := plist.Unmarshal(raw, &disabled); err != nil {
					t.Fatal(err)
				}
				_, remains := disabled[owner]
				if remains != (owner == "com.apple.test.indexowner") ||
					disabled["com.apple.bookassetd"] != true || disabled["com.example.userDisabled"] != true {
					t.Fatalf("unrelated or user disable changed: %#v", disabled)
				}
				after, _ := os.ReadFile(cache + ".orig")
				if string(after) != string(originalBytes) {
					t.Fatal("original firmware job cache changed")
				}
				catalog, _ := os.ReadFile(filepath.Join(root, "..", "netfix-auth-services.tsv"))
				if !strings.Contains(string(catalog), netFixIndexService+"\tconfigured\n") {
					t.Fatal("actual service remains pruned in catalog")
				}
			}
		})
	}
}

func TestNetFixIndexOwnerRejectsAmbiguousOriginal(t *testing.T) {
	root := t.TempDir()
	xpc := filepath.Join(root, "System/Library/xpc")
	if err := os.MkdirAll(xpc, 0o755); err != nil {
		t.Fatal(err)
	}
	cache := filepath.Join(xpc, "launchd.plist")
	job := func(label string) any {
		return map[string]any{"Label": label, "MachServices": map[string]any{netFixIndexService: true}}
	}
	if err := writePlist(cache+".orig", map[string]any{"LaunchDaemons": map[string]any{
		"one": job("com.apple.searchd"), "two": job("com.apple.test.otherowner"),
	}}); err != nil {
		t.Fatal(err)
	}
	if err := writePlist(cache, map[string]any{"LaunchDaemons": map[string]any{}}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(cache)
	if err := jobCmd([]string{"-root", root}); err == nil {
		t.Fatal("ambiguous original ownership accepted")
	}
	after, _ := os.ReadFile(cache)
	if string(before) != string(after) {
		t.Fatal("ambiguous ownership changed current jobs")
	}
	if _, err := os.Stat(filepath.Join(root, "private/var/db/com.apple.xpc.launchd/disabled.plist")); !os.IsNotExist(err) {
		t.Fatal("ambiguous ownership wrote disabled overrides")
	}
}
