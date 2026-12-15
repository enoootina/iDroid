// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"bytes"
	"crypto/sha256"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// Exact, unmodified files from iPhone14,7 24B156. Existing roots without
// a retained DeviceTree cannot be positively identified and are refused.
const (
	appTreeHash    = "e75162341260700c70a698f60e00bb19a9b98194d8431d6f19cd0071918e79c6"
	appVersionHash = "a975e2f663b090c137f2ab79d08050a759919fbf242c38ec585f916d13c781ff"
)

// Keep the intended directory pinned through extraction and publication.
// Reject symlinks in every parent, including the user-supplied root.
func appDir(path string) (*os.File, error) {
	start := "."
	if filepath.IsAbs(path) {
		start = "/"
	}
	// Android may grant traversal but not directory reads above the app sandbox.
	const flags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	first, e := unix.Open(start, flags, 0)
	if e != nil {
		return nil, e
	}
	d := os.NewFile(uintptr(first), start)
	for _, part := range strings.Split(path, "/") {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			d.Close()
			return nil, fmt.Errorf("parent traversal in %s", path)
		}
		fd, e := unix.Openat(int(d.Fd()), part, flags, 0)
		d.Close()
		if e != nil {
			return nil, fmt.Errorf("opening directory %s: %w", part, e)
		}
		d = os.NewFile(uintptr(fd), part)
	}
	return d, nil
}

func appCheckFile(base string, rel, hash string) error {
	dir, e := appDir(filepath.Join(base, filepath.Dir(rel)))
	if e != nil {
		return e
	}
	defer dir.Close()
	fd, e := unix.Openat(int(dir.Fd()), filepath.Base(rel), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return fmt.Errorf("%s: %w", rel, e)
	}
	f := os.NewFile(uintptr(fd), rel)
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return fmt.Errorf("unexpected %s", rel)
	}
	h := sha256.New()
	if _, e = io.Copy(h, io.LimitReader(f, 1<<20)); e != nil {
		return e
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != hash {
		return fmt.Errorf("expected unmodified %s for iPhone14,7 24B156", rel)
	}
	return nil
}

// Run only with the guest stopped. Never replace or merge an existing App,
// even if empty, incomplete or a dangling symlink.
func appOSCmd(args []string) error {
	fl := flag.NewFlagSet("appos", flag.ContinueOnError)
	root := fl.String("root", "", "existing offline root")
	img := fl.String("image", "", "expanded 141-08824-252.dmg")
	if e := fl.Parse(args); e != nil {
		return e
	}
	if *root == "" || *img == "" || fl.NArg() != 0 {
		return fmt.Errorf("appos -root DIR -image FILE")
	}
	if filepath.Clean(*root) != *root {
		return fmt.Errorf("use a clean root path")
	}
	if e := appCheckFile(*root, registryDir+"/"+registryTree, appTreeHash); e != nil {
		return e
	}
	if e := appCheckFile(*root, "System/Library/CoreServices/SystemVersion.plist", appVersionHash); e != nil {
		return e
	}
	links, e := appDir(filepath.Join(*root, "System/Cryptexes"))
	if e != nil {
		return e
	}
	defer links.Close()
	link, e := os.Readlink(fmt.Sprintf("/proc/self/fd/%d/App", links.Fd()))
	if e != nil || link != "../../private/preboot/Cryptexes/App" {
		return fmt.Errorf("unexpected App cryptex link")
	}
	parent, e := appDir(filepath.Join(*root, "private/preboot/Cryptexes"))
	if e != nil {
		return e
	}
	defer parent.Close()
	fd := int(parent.Fd())
	base := fmt.Sprintf("/proc/self/fd/%d", fd)
	if _, e = os.Lstat(filepath.Join(base, "App")); !os.IsNotExist(e) {
		return fmt.Errorf("App exists or cannot be checked, refusing changes")
	}
	info, e := os.Lstat(*img)
	if e != nil || !info.Mode().IsRegular() || info.Size() != appSize {
		return fmt.Errorf("expected regular expanded AppOS image")
	}
	data, e := readAppOS(nil, *img)
	if e != nil {
		return e
	}
	stage, e := os.MkdirTemp(base, ".appos-")
	if e != nil {
		return e
	}
	defer func() {
		if stage != "" {
			os.RemoveAll(stage)
		}
	}()
	im, e := openImageSource(appImage, bytes.NewReader(data), int64(len(data)))
	if e != nil {
		return e
	}
	defer im.Close()
	if e = extract(im, "", stage, nil, func(int64, int64) {}); e != nil {
		return e
	}
	for _, name := range []string{"AuthenticationServicesAgent", "browserkitd", "webinspectord", "safarifetcherd", "webbookmarksd", "webpushd", "SafariBookmarksSyncAgent", "com.apple.Safari.History", "guidedbrowsingd", "passwordbreachd"} {
		st, e := os.Lstat(filepath.Join(stage, "usr/libexec", name))
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0111 == 0 || st.Size() == 0 {
			return fmt.Errorf("AppOS missing executable %s", name)
		}
	}
	if e = os.Chmod(stage, 0755); e != nil {
		return e
	}
	if e = unix.Renameat2(fd, filepath.Base(stage), fd, "App", unix.RENAME_NOREPLACE); e != nil {
		return fmt.Errorf("atomic AppOS install: %w", e)
	}
	stage = ""
	fmt.Println("AppOS installed for iPhone14,7 24B156")
	return nil
}
