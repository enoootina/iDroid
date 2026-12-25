// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"testing"
)

func TestDuoReleaseRevalidatesSource(t *testing.T) {
	data := bytes.Repeat([]byte{0xab}, releaseChunk+7)
	src := bytes.NewReader(data)
	if _, err := indexRelease(src, int64(len(data)), "invalid"); err == nil {
		t.Fatal("wrong release accepted")
	}
	r, err := indexRelease(src, int64(len(data)), fmt.Sprintf("%x", sha256.Sum256(data)))
	if err != nil {
		t.Fatal(err)
	}
	var dst [20]byte
	n, err := r.ReadAt(dst[:], releaseChunk-4)
	if err != io.EOF || n != 11 || !bytes.Equal(dst[:n], data[releaseChunk-4:]) {
		t.Fatal(n, err)
	}
	data[0] ^= 1
	if _, err = r.ReadAt(dst[:], 0); err == nil {
		t.Fatal("mutation accepted")
	}
	if _, err = r.ReadAt(dst[:], releaseChunk); err != io.EOF {
		t.Fatal(err)
	}
}
func TestDuoVolumeComparison(t *testing.T) {
	a := make([]byte, releaseChunk+3)
	b := bytes.Clone(a)
	compare := func() error { return compareReleaseVolume(bytes.NewReader(a), bytes.NewReader(b), int64(len(a))) }
	if err := compare(); err != nil {
		t.Fatal(err)
	}
	b[len(b)-1] = 1
	if compare() == nil {
		t.Fatal("changed last block accepted")
	}
	b = b[:len(b)-1]
	if compare() == nil {
		t.Fatal("short volume accepted")
	}
}
