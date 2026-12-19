// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"os"
	"path/filepath"
	"reflect"

	"github.com/blacktop/go-plist"
)

// Apple ID / AuthKit / Store / CloudKit daemons need more headroom than the stock
// NX789J values. Upstream sysopt_rootfs_patch.py raises these limits in
// com.apple.jetsamproperties.V53.plist; without it accountsd, akd, appstored and
// amsaccountsd can be Jetsam-killed during 2FA or token refreshes.
var appleIDJetsamLimits = map[string]map[string]any{
	"com.apple.akd":                {"ActiveSoftMemoryLimit": uint64(64), "InactiveHardMemoryLimit": uint64(48)},
	"com.apple.accountsd":          {"ActiveSoftMemoryLimit": uint64(48), "InactiveHardMemoryLimit": uint64(32)},
	"com.apple.appleaccountd":      {"ActiveSoftMemoryLimit": uint64(48), "InactiveHardMemoryLimit": uint64(32)},
	"com.apple.appstored":          {"ActiveSoftMemoryLimit": uint64(96), "InactiveHardMemoryLimit": uint64(64)},
	"com.apple.amsaccountsd":       {"ActiveSoftMemoryLimit": uint64(64), "InactiveHardMemoryLimit": uint64(48)},
	"com.apple.amsengagementd":     {"ActiveSoftMemoryLimit": uint64(128), "InactiveHardMemoryLimit": uint64(96)},
	"com.apple.storekitd":          {"ActiveSoftMemoryLimit": uint64(48), "InactiveHardMemoryLimit": uint64(32)},
	"com.apple.jetpackassetd":      {"ActiveSoftMemoryLimit": uint64(48), "InactiveHardMemoryLimit": uint64(32)},
	"com.apple.cloudd":             {"ActiveSoftMemoryLimit": uint64(64), "InactiveHardMemoryLimit": uint64(48)},
	"com.apple.bird":               {"ActiveSoftMemoryLimit": uint64(48), "InactiveHardMemoryLimit": uint64(32)},
	"com.apple.cloudphotod":        {"ActiveSoftMemoryLimit": uint64(64), "InactiveHardMemoryLimit": uint64(48)},
	"com.apple.apsd":               {"ActiveSoftMemoryLimit": uint64(48), "InactiveHardMemoryLimit": uint64(32)},
	"com.apple.SecureBackupDaemon": {"ActiveSoftMemoryLimit": uint64(48), "InactiveHardMemoryLimit": uint64(32)},
	"com.apple.protectedcloudstorage.protectedcloudkeysyncing": {"ActiveSoftMemoryLimit": uint64(48), "InactiveHardMemoryLimit": uint64(32)},
	"com.apple.ckdiscretionaryd":                               {"ActiveSoftMemoryLimit": uint64(48), "InactiveHardMemoryLimit": uint64(32)},
}

// tuneAppleIDJetsam raises only the memory limits listed in appleIDJetsamLimits.
// It is idempotent and leaves all other keys and formats (binary plist) intact.
func tuneAppleIDJetsam(root string) error {
	if isWatch(root) {
		return nil
	}
	matches, err := filepath.Glob(filepath.Join(root, "System/Library/LaunchDaemons/com.apple.jetsamproperties.*.plist"))
	if err != nil || len(matches) == 0 {
		return err
	}
	for _, path := range matches {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var doc map[string]any
		if _, err := plist.Unmarshal(raw, &doc); err != nil {
			continue
		}
		v4, ok := doc["Version4"].(map[string]any)
		if !ok {
			continue
		}
		daemon, ok := v4["Daemon"].(map[string]any)
		if !ok {
			continue
		}
		override, ok := daemon["Override"].(map[string]any)
		if !ok {
			continue
		}
		changed := false
		for label, limits := range appleIDJetsamLimits {
			entry, _ := override[label].(map[string]any)
			if entry == nil {
				entry = map[string]any{}
				override[label] = entry
			}
			for key, value := range limits {
				if !reflect.DeepEqual(entry[key], value) {
					entry[key] = value
					changed = true
				}
			}
		}
		if !changed {
			continue
		}
		out, err := plist.Marshal(doc, plist.BinaryFormat)
		if err != nil {
			return err
		}
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, out, 0o644); err != nil {
			return err
		}
		if err := os.Rename(tmp, path); err != nil {
			_ = os.Remove(tmp)
			return err
		}
	}
	return nil
}
