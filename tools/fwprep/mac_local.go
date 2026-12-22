// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"reflect"
	"syscall"
	"unicode/utf8"

	"github.com/blacktop/go-plist"
	"golang.org/x/crypto/scrypt"
)

// Offline provisioning only. This local KEK is not an APFS credential and
// never grants a guest entitlement, unlocks a volume or asserts Apple trust.
const localKeyField = "idroid_local_kek_v1"
const localUserDir = "private/var/db/dslocal/nodes/Default/users"
const localUserFile = "darwin.plist"

var errLocalAccount = errors.New("unsupported account, invalid credentials or damaged local key")

func localAEAD(password, salt []byte) (cipher.AEAD, error) {
	key, err := scrypt.Key(password, salt, 1<<15, 8, 1, 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func localKEK(user map[string]any, password []byte) ([]byte, error) {
	blob, ok := user[localKeyField].([]byte)
	if !ok || len(blob) != 16+12+32+16 {
		return nil, errLocalAccount
	}
	a, err := localAEAD(password, blob[:16])
	if err != nil {
		return nil, err
	}
	key, err := a.Open(nil, nil, blob[16:], []byte(localKeyField+macDarwinGUID))
	if err != nil {
		return nil, errLocalAccount
	}
	return key, nil
}

func updateLocalAccount(user map[string]any, current, next []byte) error {
	for field, want := range map[string]string{
		"name": macDefaultUser, "uid": "501", "generateduid": macDarwinGUID,
		"authentication_authority": ";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2,SRP-RFC5054-4096-SHA512-PBKDF2>",
	} {
		if !reflect.DeepEqual(user[field], []any{want}) && !reflect.DeepEqual(user[field], []string{want}) {
			return errLocalAccount
		}
	}
	if len(current) == 0 || len(current) > 1024 || !macUserMatchesPassword(user, string(current)) {
		return errLocalAccount
	}
	var key []byte
	if _, exists := user[localKeyField]; exists {
		var err error
		key, err = localKEK(user, current)
		if err != nil {
			return err
		}
	} else {
		if string(current) != macDefaultPassword || next == nil {
			return errLocalAccount
		}
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return err
		}
	}
	defer clear(key)
	if next == nil {
		return nil
	}
	if len(next) < 12 || len(next) > 1024 || !utf8.Valid(next) || bytes.IndexByte(next, 0) >= 0 || bytes.Equal(current, next) {
		return errLocalAccount
	}
	// Never discard an SRP verifier or other material added by OpenDirectory.
	raw, ok := user["ShadowHashData"].([]any)
	if !ok || len(raw) != 1 {
		return errLocalAccount
	}
	data, _ := raw[0].([]byte)
	var shadow map[string]any
	if _, err := plist.Unmarshal(data, &shadow); err != nil || len(shadow) != 1 {
		return errLocalAccount
	}
	var salts [48]byte
	if _, err := rand.Read(salts[:]); err != nil {
		return err
	}
	a, err := localAEAD(next, salts[:16])
	if err != nil {
		return err
	}
	blob := a.Seal(salts[:16:16], nil, key, []byte(localKeyField+macDarwinGUID))
	const rounds = 210000
	shadow["SALTED-SHA512-PBKDF2"] = map[string]any{
		"iterations": rounds, "salt": salts[16:],
		"entropy": pbkdf2SHA512(next, salts[16:], rounds, 128),
	}
	encoded, err := plist.Marshal(shadow, plist.BinaryFormat)
	if err != nil {
		return err
	}
	user["ShadowHashData"] = [][]byte{encoded}
	user[localKeyField] = blob
	if reflect.DeepEqual(user["hint"], []any{macPasswordHint}) || reflect.DeepEqual(user["hint"], []string{macPasswordHint}) {
		delete(user, "hint")
	}
	return nil
}

// Read secrets from a pipe only. One line for verify, two for change.
// Never use the command on a running guest.
func macLocalCommand(args []string, input io.Reader) error {
	if len(args) != 2 || (args[0] != "change" && args[0] != "verify") || !isMac(args[1]) {
		return errLocalAccount
	}
	buf, err := io.ReadAll(io.LimitReader(input, 2051))
	defer clear(buf)
	if err != nil || len(buf) > 2050 {
		return errLocalAccount
	}
	lines := bytes.Split(bytes.TrimSuffix(buf, []byte("\n")), []byte("\n"))
	var next []byte
	if args[0] == "change" && len(lines) == 2 {
		next = lines[1]
	} else if args[0] != "verify" || len(lines) != 1 {
		return errLocalAccount
	}
	root, err := os.OpenRoot(args[1])
	if err != nil {
		return err
	}
	defer root.Close()
	if next != nil {
		kc, err := root.Open("Users/darwin/Library/Keychains")
		if err != nil {
			return err
		}
		defer kc.Close()
		entries, err := kc.ReadDir(-1)
		if err != nil || len(entries) != 0 {
			return errors.New("requires an offline, unused account with an empty Keychains directory")
		}
	}
	dir, err := root.OpenRoot(localUserDir)
	if err != nil {
		return err
	}
	defer dir.Close()
	d, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	if err := syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	info, err := dir.Lstat(localUserFile)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 || info.Mode().Perm() != 0600 {
		return errLocalAccount
	}
	raw, err := dir.ReadFile(localUserFile)
	if err != nil {
		return err
	}
	var user map[string]any
	if _, err := plist.Unmarshal(raw, &user); err != nil {
		return errLocalAccount
	}
	if err := updateLocalAccount(user, lines[0], next); err != nil || next == nil {
		return err
	}
	encoded, err := plist.Marshal(user, plist.BinaryFormat)
	if err != nil {
		return err
	}
	// Verify the serialized record before replacing the only copy.
	var check map[string]any
	if _, err := plist.Unmarshal(encoded, &check); err != nil || !macUserMatchesPassword(check, string(next)) {
		return errLocalAccount
	}
	testKey, err := localKEK(check, next)
	if err != nil {
		return err
	}
	clear(testKey)
	// A single rename publishes both the verifier and the rewrapped key.
	tmp := ".account-" + rand.Text()
	f, err := dir.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer dir.Remove(tmp)
	_, err = f.Write(encoded)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if now, err := dir.ReadFile(localUserFile); err != nil || !bytes.Equal(raw, now) {
		return errors.New("account changed during provisioning")
	}
	if err := dir.Rename(tmp, localUserFile); err != nil {
		return err
	}
	return d.Sync()
}
