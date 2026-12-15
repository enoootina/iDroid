// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAppDirRejectsLinks(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink(dir, filepath.Join(dir, "loop")); err != nil {
		t.Fatal(err)
	}
	if d, err := appDir(filepath.Join(dir, "loop")); err == nil {
		d.Close()
		t.Fatal("symlink accepted")
	}
}

func TestOfflineAppOS(t *testing.T) {
	tree, version, img := os.Getenv("APPOS_TREE"), os.Getenv("APPOS_VERSION"), os.Getenv("APPOS_IMAGE")
	if tree == "" || version == "" || img == "" {
		t.Skip("set APPOS_TREE, APPOS_VERSION, APPOS_IMAGE to original 24B156 files")
	}
	root := t.TempDir()
	put := func(path string, data []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(p string) []byte {
		t.Helper()
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	dt := filepath.Join(root, registryDir, registryTree)
	sv := filepath.Join(root, "System/Library/CoreServices/SystemVersion.plist")
	link := filepath.Join(root, "System/Cryptexes/App")
	must(os.MkdirAll(filepath.Dir(link), 0755))
	must(os.Symlink("../../private/preboot/Cryptexes/App", link))
	dest := filepath.Join(root, "private/preboot/Cryptexes/App")
	parent := filepath.Dir(dest)
	must(os.MkdirAll(parent, 0755))
	put(sv, read(version))
	run := func() error { return appOSCmd([]string{"-root", root, "-image", img}) }
	reject := func() {
		t.Helper()
		if run() == nil {
			t.Fatal("accepted invalid installation")
		}
	}
	reject()
	put(dt, []byte("wrong tree"))
	reject()
	put(dt, read(tree))
	put(sv, []byte("wrong version"))
	reject()
	put(sv, read(version))
	must(os.Rename(parent, parent+".old"))
	must(os.Symlink(parent+".old", parent))
	reject()
	must(os.Remove(parent))
	must(os.Rename(parent+".old", parent))
	must(os.Symlink("missing", dest))
	reject()
	must(os.Remove(dest))
	must(os.Mkdir(dest, 0755))
	reject()
	must(os.Remove(dest))
	bad := filepath.Join(t.TempDir(), "bad")
	put(bad, make([]byte, appSize))
	good := img
	img = bad
	reject()
	img = good
	must(run())
	target := filepath.Join(link, "usr/libexec/AuthenticationServicesAgent")
	st, err := os.Stat(target)
	must(err)
	if st.Size() != 738288 {
		t.Fatal(st.Size())
	}
	reject()
	st2, err := os.Stat(target)
	must(err)
	if !os.SameFile(st, st2) {
		t.Fatal("replaced existing data")
	}
	ls, err := os.ReadDir(parent)
	must(err)
	if len(ls) != 1 || ls[0].Name() != "App" {
		t.Fatal("unexpected staging leftovers")
	}
}

func TestAppDirTraversalOnly(t *testing.T) {
	base := t.TempDir()
	parent := filepath.Join(base, "traverse")
	child := filepath.Join(parent, "private")
	if err := os.MkdirAll(child, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(parent, 0111); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(parent, 0700)
	fd, err := appDir(child)
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	if _, err := fd.Stat(); err != nil {
		t.Fatal(err)
	}
}
