// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// Materialize both original executables from the same open APFS image.
// Matching these file digests is a staging check, never a mount authorization.
func stageDuoBoot(imagePath, parent string) error {
	f := os.Stdin
	if imagePath != "-" {
		var err error
		f, err = os.OpenFile(imagePath, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer f.Close()
	}
	return stageDuoBootFile(f, imagePath, parent)
}

func stageDuoBootFile(f *os.File, imagePath, parent string) error {
	tmp, err := os.MkdirTemp(parent, ".duo-boot-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	err = readDuoBootFiles(f, imagePath, func(path string, data []byte) error {
		dest := filepath.Join(tmp, path)
		if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
			return err
		}
		return os.WriteFile(dest, data, 0500)
	})
	if err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(parent, "duo-boot.original"))
}

func readDuoBootFiles(f *os.File, imagePath string, consume func(string, []byte) error) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("expected a regular APFS image")
	}
	return readDuoBootImage(&image{path: imagePath, source: f, size: st.Size()}, consume)
}

func readDuoBootImage(img *image, consume func(string, []byte) error) error {
	// These are identification checks for the exact restore sample, including
	// its UUID fields. Successful identification is not a seal verification.
	for _, record := range []struct {
		offset int64
		hash   string
	}{
		{0, "fc161b2c24d81cd5f271d07a0fad3cdc8640eb267617796be95bcf3a0e1b8ad5b396331d4f485dfedd52dfa2ea4bbc92"},
		{65536 * 4096, "6523c640bef3bc8fee8c4ec7e55caf9e0cd0b5a8be1347f154e6c19d5fff659df22220bbdab2611df882ea7b2e5d41da"},
	} {
		var page [4096]byte
		if _, err := img.source.ReadAt(page[:], record.offset); err != nil {
			return err
		}
		if fmt.Sprintf("%x", sha512.Sum384(page[:])) != record.hash {
			return fmt.Errorf("24B91034 APFS superblock mismatch at %d", record.offset)
		}
	}

	r, err := img.reader()
	if err != nil {
		return err
	}
	for _, item := range []struct {
		path   string
		id     uint64
		size   int64
		digest string
	}{
		{"sbin/launchd", 0x0fffffff0008574a, 639552, "55104fd54d17f8445e2db096e78aad526cc7105d50833dfcd01954a98f492e1f"},
		{"usr/lib/dyld", 0x0fffffff000857be, 1429936, "157b79dc659fa439c0b7785df6c2b9913b04296fbfd56bc32caa930195eb586a"},
	} {
		entry, err := r.Lookup(item.path)
		if err != nil {
			return err
		}
		if entry.ID != item.id {
			return fmt.Errorf("%s: wrong inode for 24B91034", item.path)
		}
		src, err := r.OpenFileID(entry.ID)
		if err != nil {
			return err
		}
		if !src.Mode.IsRegular() || src.Size != item.size {
			return fmt.Errorf("%s: unexpected file type or size", item.path)
		}
		data, err := io.ReadAll(io.NewSectionReader(src, 0, src.Size))
		if err != nil {
			return err
		}
		if int64(len(data)) != item.size || fmt.Sprintf("%x", sha256.Sum256(data)) != item.digest {
			return fmt.Errorf("%s: content differs from 24B91034", item.path)
		}
		if err := consume(item.path, data); err != nil {
			return err
		}
	}
	return nil
}

func checkDuoDocument(kind, socket, dest string) error {
	f, err := receiveFirmwareFD(socket)
	if err != nil {
		return err
	}
	defer f.Close()
	if kind == "release-volume" {
		archive, err := receiveFirmwareFD(socket + ".ipsw")
		if err != nil {
			return err
		}
		defer archive.Close()
		self, err := os.Executable()
		if err != nil {
			return err
		}
		lib := filepath.Dir(self)
		cmd := exec.Command(filepath.Join(lib, "libikernelduo.so"), "--boot-duo-system")
		cmd.Dir = dest
		cmd.ExtraFiles = []*os.File{f, archive}
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		cmd.Env = append(os.Environ(), "LD_LIBRARY_PATH="+lib)
		return cmd.Run()
	}
	if kind == "live-volume" {
		return checkDuoVolumeFD(f, dest)
	}
	return checkOpenDuoDocument(f, kind, dest)
}

func checkOpenDuoDocument(f *os.File, kind, dest string) error {
	if kind == "dmg" {
		return stageDuoBootFile(f, "selected DMG", dest)
	}
	if kind != "ipsw" {
		return fmt.Errorf("unknown Duo document type")
	}
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return fmt.Errorf("choose a local seekable IPSW or trust.zip: %w", err)
	}
	return checkDuoReleaseMetadata(f, size, dest)
}

func checkDuoReleaseMetadata(f io.ReaderAt, size int64, dest string) error {
	if err := checkDuoZIPDirectory(f, size); err != nil {
		return err
	}
	const trustName = "Firmware/141-28898-100.dmg.aea.trustcache"
	members := []ipswMember{{name: "BuildManifest.plist", size: 879262}, {name: trustName, size: 94129}}
	archive, err := parseLocalIPSW(f, size, members)
	if err != nil {
		return err
	}
	for i, m := range members {
		entry := archive.members[m.name]
		if !entry.Mode().IsRegular() || entry.CompressedSize64 > m.size+65536 {
			return fmt.Errorf("invalid %s", m.name)
		}
		r, err := entry.Open()
		if err != nil {
			return err
		}
		data, err := io.ReadAll(io.LimitReader(r, int64(m.size)+1))
		r.Close()
		if err != nil {
			return err
		}
		digests := [...]string{
			"8e339409204ec0206ae6e4bd58315cd8fff58bb057916bcfb35c55fe1d4bf864809ff4d6faf8b243fbeacc3f90c7aeb2",
			"fdb37e9c41fd235af6b624cfe67cacba886a62776202509b6720077db5efae53e130f6a994613e7dabbc22750a987c52",
		}
		if uint64(len(data)) != m.size || fmt.Sprintf("%x", sha512.Sum384(data)) != digests[i] {
			return fmt.Errorf("SHA-384 mismatch: %s", m.name)
		}
		if m.name == "BuildManifest.plist" {
			if err := checkDuoManifestOS(data); err != nil {
				return err
			}
		}
		if m.name == trustName {
			return os.WriteFile(filepath.Join(dest, "StaticTrustCache"), data, 0600)
		}
	}
	return fmt.Errorf("missing StaticTrustCache")
}
