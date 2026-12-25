// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	plist "github.com/blacktop/go-plist"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
)

const duoReleaseSHA256 = "fd1fa0b2634c5cf8db44a7578890ce4bddd3852ca03bb99d4ebe6b2c36382645"
const duoSystemAEA = "141-28898-100.dmg.aea"
const duoSystemAEASize = 9529458688
const releaseChunk = 1 << 20

// Keep an authenticated index of the exact bytes hashed on the first pass.
// Providers can return a writable backing file even for a read-only descriptor.
type releaseReader struct {
	src    io.ReaderAt
	size   int64
	blocks [][32]byte
	mu     sync.Mutex
	buf    []byte
	cached int64
}

func indexRelease(src io.ReaderAt, size int64, expected string) (*releaseReader, error) {
	if size <= 0 || size > duoReleaseIPSWSize {
		return nil, fmt.Errorf("invalid release size %d", size)
	}
	r := &releaseReader{src: src, size: size, buf: make([]byte, releaseChunk), cached: -1}
	whole := sha256.New()
	for off := int64(0); off < size; off += releaseChunk {
		chunk := r.buf[:min(int64(releaseChunk), size-off)]
		if _, err := io.ReadFull(io.NewSectionReader(src, off, int64(len(chunk))), chunk); err != nil {
			return nil, err
		}
		whole.Write(chunk)
		r.blocks = append(r.blocks, sha256.Sum256(chunk))
	}
	if fmt.Sprintf("%x", whole.Sum(nil)) != expected {
		return nil, fmt.Errorf("24B91034 IPSW SHA-256 mismatch")
	}
	return r, nil
}
func (r *releaseReader) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, fmt.Errorf("negative release offset")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for n < len(p) && off < r.size {
		i := off / releaseChunk
		chunk := r.buf[:min(int64(releaseChunk), r.size-i*releaseChunk)]
		if r.cached != i {
			r.cached = -1
			if _, err := io.ReadFull(io.NewSectionReader(r.src, i*releaseChunk, int64(len(chunk))), chunk); err != nil {
				return n, err
			}
			if sha256.Sum256(chunk) != r.blocks[i] {
				return n, fmt.Errorf("IPSW changed at block %d", i)
			}
			r.cached = i
		}
		count := copy(p[n:], chunk[off%releaseChunk:])
		off += int64(count)
		n += count
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func compareReleaseVolume(ref, selected io.ReaderAt, size int64) error {
	a, b := make([]byte, releaseChunk), make([]byte, releaseChunk)
	for off := int64(0); off < size; off += releaseChunk {
		n := min(int64(releaseChunk), size-off)
		for _, in := range []struct {
			src io.ReaderAt
			dst []byte
		}{{ref, a}, {selected, b}} {
			if _, err := io.ReadFull(io.NewSectionReader(in.src, off, n), in.dst[:n]); err != nil {
				return err
			}
		}
		if !bytes.Equal(a[:n], b[:n]) {
			return fmt.Errorf("selected DMG differs from restore OS in block at offset %d", off)
		}
	}
	return nil
}

// Reads the encrypted OS member from the indexed IPSW and compares the entire
// plaintext image with the selected DMG. Stage executable bytes only from ref.
func verifiedReleaseVolume(ipsw, volume *os.File, work string) (*image, error) {
	st, err := ipsw.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() != duoReleaseIPSWSize {
		return nil, fmt.Errorf("выбери полный IPSW 24B91034 (%d байт)", duoReleaseIPSWSize)
	}
	fmt.Println("IPSW_SHA256=checking")
	checked, err := indexRelease(ipsw, st.Size(), duoReleaseSHA256)
	if err != nil {
		return nil, err
	}
	if err = checkDuoReleaseMetadata(checked, st.Size(), work); err != nil {
		return nil, err
	}
	fmt.Println("IPSW_SHA256=verified BuildManifest=verified StaticTrustCache=verified")
	arc, err := parseLocalIPSW(checked, st.Size(), []ipswMember{{name: duoSystemAEA, size: duoSystemAEASize}})
	if err != nil {
		return nil, err
	}
	var ref *image
	if arc.isStored(duoSystemAEA) {
		section, size, err := arc.section(duoSystemAEA)
		if err != nil {
			return nil, err
		}
		ref, err = openImageSource(filepath.Join(work, duoSystemAEA), section, size)
		if err != nil {
			return nil, err
		}
	} else {
		tmp := filepath.Join(work, duoSystemAEA)
		if err := arc.extractFile(duoSystemAEA, tmp); err != nil {
			return nil, err
		}
		defer os.Remove(tmp)
		// Pin the expanded AEA against a second read from the authenticated ZIP.
		// Subsequent reads use the index even if the temporary backing changes.
		member, err := arc.members[duoSystemAEA].Open()
		if err != nil {
			return nil, err
		}
		whole := sha256.New()
		count, err := io.Copy(whole, io.LimitReader(member, duoSystemAEASize+1))
		member.Close()
		if err != nil {
			return nil, err
		}
		if count != duoSystemAEASize {
			return nil, fmt.Errorf("expanded OS member size mismatch")
		}
		f, err := os.Open(tmp)
		if err != nil {
			return nil, err
		}
		indexed, err := indexRelease(f, count, fmt.Sprintf("%x", whole.Sum(nil)))
		if err != nil {
			f.Close()
			return nil, err
		}
		ref, err = openImageSource(tmp, indexed, count)
		if err != nil {
			f.Close()
			return nil, err
		}
		ref.file = f
	}
	st, err = volume.Stat()
	if err != nil {
		ref.Close()
		return nil, err
	}
	if !st.Mode().IsRegular() || ref.size != 10871635968 || st.Size() != ref.size {
		ref.Close()
		return nil, fmt.Errorf("restore OS and selected volume sizes differ from 24B91034")
	}
	if err = compareReleaseVolume(ref.source, volume, ref.size); err != nil {
		ref.Close()
		return nil, err
	}
	fmt.Printf("RESTORE_VOLUME_BYTES_MATCH=%d\n", ref.size)
	return ref, nil
}

func checkDuoManifestOS(raw []byte) error {
	type component struct {
		Digest  []byte
		Trusted bool
		Info    struct{ Path string }
	}
	var m struct {
		ProductBuildVersion   string
		SupportedProductTypes []string
		BuildIdentities       []struct {
			Info     struct{ DeviceClass, Variant string }
			Manifest map[string]component
		}
	}
	if _, err := plist.Unmarshal(raw, &m); err != nil {
		return err
	}
	if m.ProductBuildVersion != "24B91034" || !slices.Contains(m.SupportedProductTypes, "iPhone19,4") {
		return fmt.Errorf("incorrect Duo restore identity")
	}
	for _, id := range m.BuildIdentities {
		if id.Info.DeviceClass != "v68ap" || id.Info.Variant != "Customer Erase Install (IPSW)" {
			continue
		}
		image, trust := id.Manifest["OS"], id.Manifest["StaticTrustCache"]
		if image.Trusted && image.Info.Path == duoSystemAEA && fmt.Sprintf("%x", image.Digest) == "fbe2e6628f3b0c14a4140bcfd48fa46670982cd48e1eccf08fbd5a30169ef4dc5e6c49cc5c6ce3d20a4f51434a2af576" &&
			trust.Trusted && trust.Info.Path == "Firmware/"+duoSystemAEA+".trustcache" && fmt.Sprintf("%x", trust.Digest) == "fdb37e9c41fd235af6b624cfe67cacba886a62776202509b6720077db5efae53e130f6a994613e7dabbc22750a987c52" {
			return nil
		}
	}
	return fmt.Errorf("release OS and StaticTrustCache do not share the expected restore identity")
}
