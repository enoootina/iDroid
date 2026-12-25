// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const duoCacheBase = "dyld_shared_cache_arm64e_x1"

// Stage original files, including optional companions, without opening any writable
// mapping. A complete directory is published by rename on the same filesystem.
// File membership is by name; firmware authenticity belongs to the install path.
func stageDuoCache(src, parent string, trustPath ...string) error {
	if len(trustPath) > 1 {
		return fmt.Errorf("expected a single Duo system trust cache or IPSW")
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	output := filepath.Join(parent, "duo-cache.original")
	if _, err := os.Lstat(output); err == nil {
		return fmt.Errorf("%s already exists", output)
	} else if !os.IsNotExist(err) {
		return err
	}
	tmp, err := os.MkdirTemp(parent, ".duo-cache-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if len(trustPath) == 1 {
		data, err := readDuoTrust(trustPath[0])
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(tmp, duoTrustName), data, 0400); err != nil {
			return err
		}
		info, err := os.Stat(trustPath[0])
		if err != nil {
			return err
		}
		if info.Size() == duoReleaseIPSWSize {
			for _, record := range duoSystemVolumeRecords {
				data, err := readDuoTrustRecord(trustPath[0], record.name, record.size, record.digest)
				if err != nil {
					return fmt.Errorf("%s: %w", record.name, err)
				}
				if err := os.WriteFile(filepath.Join(tmp, record.name), data, 0400); err != nil {
					return err
				}
			}
		}
	}
	mainCopied := false
	for _, entry := range entries {
		if !belongsToCache(entry.Name(), duoCacheBase) {
			continue
		}
		if err := copyDuoFile(src, filepath.Join(tmp, entry.Name()), entry); err != nil {
			return fmt.Errorf("%s: %w", entry.Name(), err)
		}
		if entry.Name() == duoCacheBase {
			mainCopied = true
		}
	}
	if !mainCopied {
		return fmt.Errorf("missing %s", duoCacheBase)
	}
	return os.Rename(tmp, output)
}

func copyDuoFile(src, dst string, entry os.DirEntry) error {
	info, err := entry.Info()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("expected a regular cache file")
	}
	in, err := os.Open(filepath.Join(src, entry.Name()))
	if err != nil {
		return err
	}
	defer in.Close()
	opened, err := in.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(info, opened) {
		return fmt.Errorf("source changed while opening")
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(out, in)
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if n != info.Size() {
		return fmt.Errorf("source size changed during copy")
	}
	return closeErr
}
