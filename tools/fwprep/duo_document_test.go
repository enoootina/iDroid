// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Use release fixtures outside the source tree. Read through the open handles.
func TestSelectedDuoDocuments(t *testing.T) {
	dest := t.TempDir()
	for _, kind := range []string{"ipsw", "dmg"} {
		path := os.Getenv("DUO_FIXTURE_" + kind)
		if path == "" {
			t.Skip("release fixture not supplied")
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		err = checkOpenDuoDocument(f, kind, dest)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"StaticTrustCache", "duo-boot.original/sbin/launchd", "duo-boot.original/usr/lib/dyld"} {
		if _, err := os.Stat(filepath.Join(dest, p)); err != nil {
			t.Fatal(err)
		}
	}
}
