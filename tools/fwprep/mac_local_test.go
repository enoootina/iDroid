// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/blacktop/go-plist"
)

func TestLocalProvisioning(t *testing.T) {
	root := t.TempDir()
	write := func(name string, rec map[string]any) {
		t.Helper()
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		b, err := plist.Marshal(rec, plist.BinaryFormat)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("System/Library/CoreServices/SystemVersion.plist", map[string]any{"ProductName": "macOS"})
	kc := filepath.Join(root, "Users/darwin/Library/Keychains")
	if err := os.MkdirAll(kc, 0700); err != nil {
		t.Fatal(err)
	}
	salt := []byte("test-only-salt-1")
	hash, err := plist.Marshal(map[string]any{"SALTED-SHA512-PBKDF2": map[string]any{
		"salt": salt, "entropy": pbkdf2SHA512([]byte(macDefaultPassword), salt, 1000, 128), "iterations": 1000,
	}}, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	name := localUserDir + "/" + localUserFile
	write(name, map[string]any{
		"name": []string{macDefaultUser}, "uid": []string{"501"}, "generateduid": []string{macDarwinGUID},
		"authentication_authority": []string{";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2,SRP-RFC5054-4096-SHA512-PBKDF2>"},
		"ShadowHashData": [][]byte{hash}, "hint": []string{macPasswordHint},
	})
	read := func() []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	record := func() map[string]any {
		var m map[string]any
		if _, err := plist.Unmarshal(read(), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	run := func(op, data string, success bool) {
		t.Helper()
		before := read()
		err := macLocalCommand([]string{op, root}, strings.NewReader(data))
		if success != (err == nil) {
			t.Fatalf("%s expected success=%v, got %v", op, success, err)
		}
		if (!success || op == "verify") && !bytes.Equal(before, read()) {
			t.Fatal("unexpected account mutation")
		}
	}
	const first, second = "initial-test-password", "replacement-test-password"
	run("change", "incorrect\n"+first, false)
	run("change", macDefaultPassword+"\nshort", false)
	run("change", macDefaultPassword+"\n"+first+"\n", true)
	run("verify", first, true)
	m := record()
	key, err := localKEK(m, []byte(first))
	if err != nil || len(key) != 32 || bytes.Contains(read(), key) || bytes.Contains(read(), []byte(first)) || m["hint"] != nil {
		t.Fatal("invalid encrypted key or stale hint")
	}
	run("change", first+"\n"+second, true)
	run("verify", first, false)
	run("verify", second, true)
	m = record()
	reloaded, err := localKEK(m, []byte(second))
	if err != nil || !bytes.Equal(key, reloaded) {
		t.Fatal("key lost after password change")
	}
	if _, err := localKEK(m, []byte(first)); err == nil {
		t.Fatal("old password still opens current token")
	}
	if err := os.WriteFile(filepath.Join(kc, "login.keychain-db"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	run("change", second+"\n"+first, false)
	m[localKeyField].([]byte)[30] ^= 1
	write(name, m)
	run("verify", second, false)
}
