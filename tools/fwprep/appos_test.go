// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestAppOSDeviceSelection(t *testing.T) {
	for dev, fw := range firmwares {
		count := 0
		for _, m := range fw.members() {
			if m.name == appImage {
				count++
				if m.stored || m.size != appSize {
					t.Fatal(dev, m)
				}
			}
		}
		if (dev == phoneDevice && count != 1) || (dev != phoneDevice && count != 0) {
			t.Fatal(dev, count)
		}
	}
}

func TestAppOSPreflight(t *testing.T) {
	root := t.TempDir()
	fw := t.TempDir()
	path := filepath.Join(fw, appImage)
	marker := filepath.Join(root, "existing")
	if e := os.WriteFile(marker, nil, 0600); e != nil {
		t.Fatal(e)
	}
	for _, size := range []int{1, appSize, appSize + 1} {
		if e := os.WriteFile(path, make([]byte, size), 0600); e != nil {
			t.Fatal(e)
		}
		if e := install([]string{"-root", root, "-firmware", fw, "-ikernel", "unused"}); e == nil {
			t.Fatal("accepted bad AppOS")
		}
		if _, e := os.Stat(marker); e != nil {
			t.Fatal("removed root before AppOS check")
		}
	}
}

// Set APPOS_IPSW to the original 24B156 iPhone14,7 archive for this optional check.
func TestAppOSBothSources(t *testing.T) {
	path := os.Getenv("APPOS_IPSW")
	if path == "" {
		t.Skip("APPOS_IPSW not supplied")
	}
	in, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer in.Close()
	a, e := openLocalIPSW(in, firmwares[phoneDevice])
	if e != nil {
		t.Fatal(e)
	}
	b, e := readAppOS(a, "")
	if e != nil {
		t.Fatal(e)
	}
	f := filepath.Join(t.TempDir(), appImage)
	if e = os.WriteFile(f, b, 0600); e != nil {
		t.Fatal(e)
	}
	c, e := readAppOS(nil, f)
	if e != nil || !bytes.Equal(b, c) {
		t.Fatal("expanded image mismatch", e)
	}
	a.members[appImage].CRC32 ^= 1
	if _, e = readAppOS(a, ""); e == nil {
		t.Fatal("accepted corrupt ZIP checksum")
	}
	root := t.TempDir()
	link := filepath.Join(root, "System/Cryptexes/App")
	if e = os.MkdirAll(filepath.Dir(link), 0755); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink("../../private/preboot/Cryptexes/App", link); e != nil {
		t.Fatal(e)
	}
	if e = extractAppOS(root, c); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"AuthenticationServicesAgent", "browserkitd", "webinspectord", "safarifetcherd", "webbookmarksd", "webpushd", "SafariBookmarksSyncAgent", "com.apple.Safari.History", "guidedbrowsingd", "passwordbreachd"} {
		info, e := os.Stat(filepath.Join(link, "usr/libexec", name))
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 || info.Size() == 0 {
			t.Fatal(name, e)
		}
	}
}
