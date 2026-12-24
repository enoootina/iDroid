// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

const (
	duoTrustName   = "141-28400-104.dmg.aea.trustcache"
	duoTrustMember = "Firmware/" + duoTrustName
	duoTrustSize   = 3191
	// Complete release trust metadata, as verified again by ikernel in duo_pages.cpp.
	duoTrustSHA256     = "2573c798af91e17bedf82ecb5b35f9b1d1b93fce527c7627526064d2c52ab33a"
	duoReleaseIPSWSize = 13445557143 // iPhone19,4 24B91034 Apple restore IPSW
)

func readDuoTrust(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || opened.Size() <= 0 || opened.Size() > duoReleaseIPSWSize {
		return nil, fmt.Errorf("expected a regular Duo trust record or release IPSW")
	}
	var magic [4]byte
	if _, err := f.ReadAt(magic[:], 0); err != nil {
		return nil, err
	}
	if string(magic[:]) != "PK\x03\x04" {
		if opened.Size() != duoTrustSize {
			return nil, fmt.Errorf("wrong size for %s", duoTrustName)
		}
		return verifiedDuoTrust(f)
	}
	if err := checkDuoZIPDirectory(f, opened.Size()); err != nil {
		return nil, err
	}
	z, err := parseLocalIPSW(f, opened.Size(), []ipswMember{{name: duoTrustMember, size: duoTrustSize}})
	if err != nil {
		return nil, err
	}
	member := z.members[duoTrustMember]
	if !member.Mode().IsRegular() || member.Flags&1 != 0 ||
		member.CompressedSize64 > 64*1024 ||
		(member.Method != zip.Store && member.Method != zip.Deflate) {
		return nil, fmt.Errorf("invalid release trust member %s", duoTrustMember)
	}
	r, err := member.Open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return verifiedDuoTrust(r)
}

func verifiedDuoTrust(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, duoTrustSize+1))
	if err != nil {
		return nil, err
	}
	hash := sha256.Sum256(data)
	if len(data) != duoTrustSize || hex.EncodeToString(hash[:]) != duoTrustSHA256 {
		return nil, fmt.Errorf("Duo release trust metadata does not match 24B91034")
	}
	return data, nil
}

// Bound directory allocation before archive/zip reads an untrusted ZIP64
// count. Record offsets are from the PKWARE APPNOTE end-of-directory layouts.
func checkDuoZIPDirectory(r io.ReaderAt, size int64) error {
	const maxDirectorySize = 8 << 20
	const eocdSize = 22
	readTail := min(size, eocdSize+65535)
	if readTail < eocdSize {
		return zip.ErrFormat
	}
	tail := make([]byte, readTail)
	if _, err := r.ReadAt(tail, size-readTail); err != nil {
		return err
	}
	i := bytes.LastIndex(tail[:len(tail)-eocdSize+4], []byte("PK\x05\x06"))
	if i < 0 {
		return zip.ErrFormat
	}
	end := tail[i:]
	le := binary.LittleEndian
	if int(le.Uint16(end[20:])) != len(end)-eocdSize {
		return zip.ErrFormat
	}
	entries := uint64(le.Uint16(end[10:]))
	dirLen := uint64(le.Uint32(end[12:]))
	dirOffset := uint64(le.Uint32(end[16:]))
	endOffset := uint64(size-readTail) + uint64(i)
	if entries == 0xffff || dirLen == 0xffffffff || dirOffset == 0xffffffff {
		var locator [20]byte
		if endOffset < 20 {
			return zip.ErrFormat
		}
		if _, err := r.ReadAt(locator[:], int64(endOffset)-20); err != nil {
			return err
		}
		recordOffset := le.Uint64(locator[8:])
		if string(locator[:4]) != "PK\x06\x07" || le.Uint32(locator[4:]) != 0 ||
			le.Uint32(locator[16:]) != 1 || endOffset < 76 || recordOffset > endOffset-76 {
			return zip.ErrFormat
		}
		var record [56]byte
		if _, err := r.ReadAt(record[:], int64(recordOffset)); err != nil {
			return err
		}
		if string(record[:4]) != "PK\x06\x06" {
			return zip.ErrFormat
		}
		entries, dirLen, dirOffset = le.Uint64(record[32:]), le.Uint64(record[40:]), le.Uint64(record[48:])
		endOffset = recordOffset
	}
	if entries == 0 || entries > 65536 || dirLen > maxDirectorySize ||
		dirLen > endOffset || dirOffset != endOffset-dirLen {
		return fmt.Errorf("invalid Duo IPSW directory size, offset or entry count")
	}
	return nil
}
