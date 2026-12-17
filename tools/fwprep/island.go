// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/blacktop/go-plist"
)

// SpringBoard decides whether a phone has the Dynamic Island from MobileGestalt's cache.
// The iPhone 14 (iPhone14,7) firmware reports ArtworkDeviceSubType 2532 and no Dynamic
// Island capability, so its SpringBoard stays on the notched status bar. These two keys
// make it lay out and run the island natively (iPhone 14 Pro's 2556 layout, and the
// capability flag modern iOS checks as well); like the jailbreak/restore tools did, only
// this cache is changed, not the product, board, CPU or serial.
const (
	islandArtworkKey    = "oPeik/9e8lQWMszEjbPzng"
	islandSubtypeKey    = "ArtworkDeviceSubType"
	islandCapabilityKey = "YlEtTtHlNesRBMal1CqRaA"
	islandSubtype       = 2556
)

// The SystemGroup cache is the one MobileGestalt reads on iOS; the old per-user path is
// kept for roots that still carry one (Kernel.clearMobileGestaltCache removes both).
const (
	islandCachePath   = "private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist"
	islandLegacyCache = "private/var/mobile/Library/Caches/com.apple.MobileGestalt.plist"
)

func islandCachePaths(root string) []string {
	paths := []string{filepath.Join(root, islandCachePath), filepath.Join(root, islandLegacyCache)}
	shared := filepath.Join(root, "private/var/containers/Shared/SystemGroup")
	if entries, err := os.ReadDir(shared); err == nil {
		first := paths[0]
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			p := filepath.Join(shared, e.Name(), "Library/Caches/com.apple.MobileGestalt.plist")
			if p != first {
				paths = append(paths, p)
			}
		}
	}
	return paths
}

func plistIntEquals(v any, want uint64) bool {
	switch n := v.(type) {
	case uint64:
		return n == want
	case int64:
		return n >= 0 && uint64(n) == want
	case int:
		return n >= 0 && uint64(n) == want
	case float64:
		return n == float64(want)
	}
	return false
}

func plistTrue(v any) bool {
	switch n := v.(type) {
	case bool:
		return n
	case uint64:
		return n != 0
	case int64:
		return n != 0
	case int:
		return n != 0
	case float64:
		return n != 0
	}
	return false
}

// patchIslandCache sets the island keys in one cache, keeping every other key and type.
// Says whether the file had to change; a missing or non-regular file is left alone.
func patchIslandCache(path string) (bool, error) {
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !st.Mode().IsRegular() {
		return false, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	doc := map[string]any{}
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		return false, fmt.Errorf("%s: %v", path, err)
	}
	if doc == nil {
		return false, fmt.Errorf("%s: not a dictionary", path)
	}
	extra, ok := doc["CacheExtra"].(map[string]any)
	if !ok {
		return false, fmt.Errorf("%s: no CacheExtra dictionary", path)
	}
	art, ok := extra[islandArtworkKey].(map[string]any)
	if !ok {
		if extra[islandArtworkKey] != nil {
			return false, fmt.Errorf("%s: %s is not a dictionary", path, islandArtworkKey)
		}
		art = map[string]any{}
		extra[islandArtworkKey] = art
	}
	changed := false
	if !plistIntEquals(art[islandSubtypeKey], islandSubtype) {
		art[islandSubtypeKey] = uint64(islandSubtype)
		changed = true
	}
	if !plistTrue(extra[islandCapabilityKey]) {
		extra[islandCapabilityKey] = true
		changed = true
	}
	if !changed {
		return false, nil
	}
	out, err := plist.Marshal(doc, plist.BinaryFormat)
	if err != nil {
		return false, fmt.Errorf("%s: %v", path, err)
	}
	mode := st.Mode().Perm()
	if mode == 0 {
		mode = 0o644
	}
	if err := writeFileAtomicMode(path, out, mode); err != nil {
		return false, fmt.Errorf("%s: %v", path, err)
	}
	return true, nil
}

// enableIsland patches every MobileGestalt cache present in root. A fresh Data volume
// has none yet: the guest makes it at first boot, and the next boot patches it.
func enableIsland(root string) error {
	patched := 0
	for _, path := range islandCachePaths(root) {
		changed, err := patchIslandCache(path)
		if err != nil {
			return err
		}
		if changed {
			patched++
		}
	}
	if patched == 0 {
		fmt.Println("island: MobileGestalt cache not present or already patched")
	}
	return nil
}

func islandCmd(args []string) error {
	fl := flag.NewFlagSet("island", flag.ExitOnError)
	root := fl.String("root", "", "the root whose MobileGestalt cache to enable the Dynamic Island in")
	fl.Parse(args)
	if *root == "" || fl.NArg() != 0 {
		usage()
	}
	return enableIsland(*root)
}
