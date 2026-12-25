// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Keep vendor metadata out of the source tree. Release validation can supply
// the original public trust record to exercise the exact production pin.
func duoReleaseTrustFixture(t *testing.T) []byte {
	t.Helper()
	path := os.Getenv("FWPREP_TEST_DUO_TRUST_RECORD")
	if path == "" {
		t.Skip("set FWPREP_TEST_DUO_TRUST_RECORD to test original release metadata")
	}
	record, err := readDuoTrust(path)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func testDuoTrustArchive(t *testing.T, data []byte, names []string, method uint16, offset int64) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "input.ipsw")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if offset != 0 {
		// A sparse unrelated ZIP area exercises genuine 64-bit directory offsets.
		if _, err := f.Write([]byte("PK\x03\x04")); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			t.Fatal(err)
		}
	}
	w := zip.NewWriter(f)
	w.SetOffset(offset)
	for _, name := range names {
		out, err := w.CreateHeader(&zip.FileHeader{Name: name, Method: method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := out.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDuoTrustRecordFromArchive(t *testing.T) {
	record := duoReleaseTrustFixture(t)
	for _, tc := range []struct {
		name   string
		method uint16
		offset int64
	}{
		{"store", zip.Store, 0}, {"deflate", zip.Deflate, 0}, {"zip64", zip.Store, 1 << 32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := testDuoTrustArchive(t, record, []string{"unrelated.bin", duoTrustMember}, tc.method, tc.offset)
			got, err := readDuoTrust(path)
			if err != nil || !bytes.Equal(got, record) {
				t.Fatalf("unexpected metadata from archive: %v", err)
			}
		})
	}
}

func TestDuoTrustRejectsInvalidMetadata(t *testing.T) {
	data := bytes.Repeat([]byte{0x42}, duoTrustSize)
	for _, tc := range []struct {
		name  string
		names []string
		data  []byte
		want  string
	}{
		{"wrong firmware", []string{duoTrustMember}, data, "does not match"},
		{"missing", []string{duoTrustName}, data, "missing"},
		{"duplicate", []string{duoTrustMember, duoTrustMember}, data, "duplicate"},
		{"large", []string{duoTrustMember}, make([]byte, duoTrustSize+1), "wrong-sized"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := testDuoTrustArchive(t, tc.data, tc.names, zip.Deflate, 0)
			if _, err := readDuoTrust(p); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("wanted %q, got %v", tc.want, err)
			}
		})
	}
}

func TestDuoTrustRejectsNonregularInput(t *testing.T) {
	raw := testDuoTrustArchive(t, make([]byte, duoTrustSize), []string{duoTrustMember}, zip.Store, 0)
	link := filepath.Join(t.TempDir(), "link.ipsw")
	if err := os.Symlink(raw, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readDuoTrust(link); err == nil {
		t.Fatalf("unexpected symlink result: %v", err)
	}
}

func TestDuoTrustRejectsOversizeZIP64Directory(t *testing.T) {
	// A real zip64 end record with an unreasonable entry count must fail
	// before archive/zip allocates a member slice of that size.
	p := testDuoTrustArchive(t, make([]byte, duoTrustSize), []string{duoTrustMember}, zip.Store, 1<<32)
	f, err := os.OpenFile(p, os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	var locator [20]byte
	if _, err := f.ReadAt(locator[:], info.Size()-22-20); err != nil {
		t.Fatal(err)
	}
	if string(locator[:4]) != "PK\x06\x07" {
		t.Fatal("missing ZIP64 locator")
	}
	recOffset := int64(binary.LittleEndian.Uint64(locator[8:]))
	var count [8]byte
	binary.LittleEndian.PutUint64(count[:], 1<<28)
	if _, err := f.WriteAt(count[:], recOffset+32); err != nil {
		t.Fatal(err)
	}
	if _, err := readDuoTrust(p); err == nil || !strings.Contains(err.Error(), "entry count") {
		t.Fatalf("unexpected directory-size result: %v", err)
	}
}

func TestDuoVolumeRecordsFromRelease(t *testing.T) {
	dir := os.Getenv("FWPREP_TEST_DUO_VOLUME_RECORD_DIR")
	if dir == "" {
		t.Skip("set FWPREP_TEST_DUO_VOLUME_RECORD_DIR to exercise release records")
	}
	for _, record := range duoSystemVolumeRecords {
		t.Run(record.name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(dir, record.name))
			if err != nil {
				t.Fatal(err)
			}
			path := testDuoTrustArchive(t, data, []string{"Firmware/" + record.name}, zip.Store, 0)
			got, err := readDuoTrustRecord(path, record.name, record.size, record.digest)
			if err != nil || !bytes.Equal(data, got) {
				t.Fatalf("release record mismatch: %v", err)
			}
			data[len(data)-1] ^= 1
			if _, err := verifiedDuoTrust(bytes.NewReader(data), record.size, record.digest); err == nil {
				t.Fatal("damaged release record accepted")
			}
		})
	}
}
