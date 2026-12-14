// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Run only before launchd starts, and only for the phone root. A prior crash
// loop matching upstream issue 1435 justifies a one-time, reversible reset of
// the poster store. Do not remove photos, accounts, preferences or other caches.
const posterBackup = "netfix-poster-backup-v1"
var posterPaths = []string{
	"private/var/mobile/Library/Application Support/PRBPosterExtensionDataStore",
	"private/var/mobile/Library/Caches/com.apple.PosterBoard",
}

func posterCrashLoop(path string) (bool, error) {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) { return false, nil }
	if err != nil { return false, err }
	defer file.Close()
	info, err := file.Stat()
	if err != nil { return false, err }
	if !info.Mode().IsRegular() { return false, fmt.Errorf("prior log is not regular") }
	const limit = 2 << 20
	start := info.Size() - limit
	if start < 0 { start = 0 }
	if _, err := file.Seek(start, io.SeekStart); err != nil { return false, err }
	raw, err := io.ReadAll(io.LimitReader(file, limit))
	if err != nil { return false, err }
	count := 0
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if bytes.Contains(line, []byte("descriptors must have descriptorIdentifiers")) &&
			bytes.Contains(line, []byte("com.apple.ClockPoster.ClockPosterExtension")) &&
			bytes.Contains(line, []byte("/PRPosterRoleAmbient/")) {
			count++
		}
	}
	return count >= 3, nil
}

func recoverPosterStore(root string) error {
	root, err := filepath.EvalSymlinks(root)
	if err != nil { return err }
	root, err = filepath.Abs(root)
	if err != nil { return err }
	home := filepath.Dir(root)
	backup := filepath.Join(home, posterBackup)
	if _, err := os.Lstat(backup); err == nil {
		fmt.Println("NETFIX POSTER_RECOVERY status=already-attempted")
		return nil
	} else if !errors.Is(err, os.ErrNotExist) { return err }
	loop, err := posterCrashLoop(filepath.Join(home, "ikernel.log"))
	if err != nil || !loop { return err }

	// Validate both paths before moving either. Reject links and paths that
	// resolve outside the firmware's root; never follow guest symlinks.
	type move struct { from, to string }
	var moves []move
	for _, rel := range posterPaths {
		from := filepath.Join(root, rel)
		info, err := os.Lstat(from)
		if errors.Is(err, os.ErrNotExist) { continue }
		if err != nil { return err }
		resolved, err := filepath.EvalSymlinks(from)
		if err != nil { return err }
		if !info.IsDir() || resolved != from ||
			!strings.HasPrefix(resolved, root + string(os.PathSeparator)) {
			return fmt.Errorf("poster path is not a direct directory inside root")
		}
		moves = append(moves, move{from, filepath.Join(backup, filepath.Base(from))})
	}
	if len(moves) == 0 { return nil }
	// The new directory is also the one-shot marker. Never overwrite an
	// existing backup, even if a prior attempt was interrupted.
	if err := os.Mkdir(backup, 0700); err != nil { return err }
	for i, m := range moves {
		if err := os.Rename(m.from, m.to); err != nil {
			for j := i-1; j >= 0; j-- {
				if restoreErr := os.Rename(moves[j].to, moves[j].from); restoreErr != nil {
					fmt.Println("NETFIX POSTER_RECOVERY status=rollback-incomplete backup-retained")
				}
			}
			return err
		}
	}
	fmt.Printf("NETFIX POSTER_RECOVERY status=backed-up count=%d\n", len(moves))
	return nil
}
