// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/blacktop/go-plist"
)

func TestReopenSetupPreservesUserFiles(t *testing.T) {
	for _, product := range []string{"iPhone OS", "iPadOS"} {
		t.Run(product, func(t *testing.T) {
			path := t.TempDir()
			version := filepath.Join(path, "System/Library/CoreServices/SystemVersion.plist")
			buddy := filepath.Join(path, "private/var/mobile/Library/Preferences", setupPreferences)
			document := filepath.Join(path, "private/var/mobile/Media/test.txt")
			for _, name := range []string{version, buddy, document} {
				if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if err := writePlist(version, map[string]any{"ProductName": product}); err != nil {
				t.Fatal(err)
			}
			if err := writePlist(buddy, map[string]any{
				"SetupDone": true, "SetupFinishedAllSteps": true, "ForceNoBuddy": true, "Language": "zh-Hans",
			}); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(document, []byte("user data"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := reopenSetup(path); err != nil {
				t.Fatal(err)
			}
			first, err := os.ReadFile(buddy)
			if err != nil {
				t.Fatal(err)
			}
			var prefs map[string]any
			if _, err := plist.Unmarshal(first, &prefs); err != nil || len(prefs) != 1 || prefs["Language"] != "zh-Hans" {
				t.Fatalf("unexpected remaining preferences: %v (%v)", prefs, err)
			}
			if err := reopenSetup(path); err != nil {
				t.Fatal(err)
			}
			second, err := os.ReadFile(buddy)
			if err != nil || !bytes.Equal(first, second) {
				t.Fatalf("repeated request changed the preferences: %v", err)
			}
			data, err := os.ReadFile(document)
			if err != nil || string(data) != "user data" {
				t.Fatalf("user data changed: %q (%v)", data, err)
			}
		})
	}
}
