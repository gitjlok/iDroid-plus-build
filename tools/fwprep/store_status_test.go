// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/blacktop/go-plist"
)

func storePlist(t *testing.T, root, name string, value any) string {
	t.Helper()
	path := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	raw, err := plist.Marshal(value, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestStoreStatus(t *testing.T) {
	const other = "private-do-not-export"
	const concurrent = "com.apple.SecureBackupDaemon.concurrent"
	jobs := map[string]any{
		"one": map[string]any{
			"Label": "com.apple.appleaccountd", "Disabled": true,
			"ProgramArguments": []any{other, "com.apple.appstored"},
			"MachServices":     map[string]any{other: true},
			"LaunchEvents":     map[string]any{urlSessionEvent: map[string]any{other: map[string]any{}}},
		},
		"two": map[string]any{
			"Label":        "com.apple.SecureBackupDaemon",
			"MachServices": map[string]any{concurrent: map[string]any{}, "com.apple.appstored": true},
		},
		"three": map[string]any{"Label": other, "EnvironmentVariables": map[string]any{other: other}},
		"four":  map[string]any{"Label": "com.apple.akd"},
	}
	root := t.TempDir()
	path := storePlist(t, root, "System/Library/xpc/launchd.plist", map[string]any{"LaunchDaemons": jobs})
	check := func(lines ...string) {
		t.Helper()
		var b bytes.Buffer
		before, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := reportStoreJobs(root, &b); err != nil {
			t.Fatal(err)
		}
		after, err := os.Stat(path)
		if err != nil || !os.SameFile(before, after) || before.ModTime() != after.ModTime() {
			t.Fatal("status check changed job cache")
		}
		if b.Len() > 4096 || strings.Contains(b.String(), other) {
			t.Fatal("unbounded or unfiltered status")
		}
		for _, line := range lines {
			if !strings.Contains(b.String(), line) {
				t.Errorf("missing %q", line)
			}
		}
	}
	check("com.apple.appleaccountd present=true disabled=true mach=1 urlsession=1",
		"com.apple.appstored present=false", concurrent+" job=false mach_service=true",
		"com.apple.akd present=true disabled=false")
	storePlist(t, root, "private/var/db/com.apple.xpc.launchd/disabled.plist",
		map[string]any{"com.apple.appleaccountd": false, "com.apple.akd": true, other: true})
	check("com.apple.appleaccountd present=true disabled=false", "com.apple.akd present=true disabled=true")
	delete(jobs, "two")
	jobs["five"] = map[string]any{"Label": concurrent}
	storePlist(t, root, "System/Library/xpc/launchd.plist", map[string]any{"LaunchDaemons": jobs})
	check(concurrent + " job=true mach_service=false")
}

func TestStoreStatusInvalid(t *testing.T) {
	root := t.TempDir()
	path := storePlist(t, root, "System/Library/xpc/launchd.plist", map[string]any{"wrong": []any{}})
	check := func() {
		t.Helper()
		var b bytes.Buffer
		if err := reportStoreJobs(root, &b); err == nil || b.Len() != 0 {
			t.Fatal("invalid status reported")
		}
	}
	check()
	if err := os.Truncate(path, (16<<20)+1); err != nil {
		t.Fatal(err)
	}
	check()
	outside := storePlist(t, t.TempDir(), "valid.plist", map[string]any{"LaunchDaemons": map[string]any{}})
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
	check()
}

func TestStoreUpgrade(t *testing.T) {
	root := t.TempDir()
	const file = "System/Library/xpc/launchd.plist"
	const account = "com.apple.accountsd"
	var jobs = map[string]any{
		anisetteJobKey: map[string]any{"Label": "dev.idroid.anisetted", "KeepAlive": true},
		"system":       map[string]any{"Label": account, "MachServices": map[string]any{account: true}},
	}
	path := storePlist(t, root, file, map[string]any{"LaunchDaemons": jobs})
	for _, name := range []string{"usr/libexec/idroid-anisetted", "private/var/idroid/sapd/anisette_url.txt",
		"private/var/mobile/Library/Accounts/sentinel"} {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("unchanged"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 2; i++ {
		if err := ensureOwnJobs(root); err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = plist.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		result := doc["LaunchDaemons"].(map[string]any)
		aniJob, _ := result[anisetteJobKey].(map[string]any)
		if aniJob == nil || aniJob["Label"] != "dev.idroid.anisetted" ||
			aniJob["UserName"] != "root" || aniJob["RunAtLoad"] != true ||
			aniJob["KeepAlive"] != true || aniJob["ProgramArguments"] == nil ||
			result[installerJobKey] == nil || !reflect.DeepEqual(result["system"], jobs["system"]) {
			t.Fatal("unexpected migration of launchd jobs")
		}
		if b, err := os.ReadFile(filepath.Join(root, "private/var/mobile/Library/Accounts/sentinel")); err != nil || string(b) != "unchanged" {
			t.Fatal("account file changed")
		}
	}
}

func TestStoreTransferEvents(t *testing.T) {
	for _, watch := range []bool{false, true} {
		for _, label := range []string{"com.apple.akd", "com.apple.accountsd", "com.apple.appleaccountd",
			"com.apple.appstored", "com.apple.itunesstored", "com.apple.amsaccountsd",
			"com.apple.amsengagementd", "com.apple.storekitd", "com.apple.jetpackassetd",
			"com.apple.installcoordinationd", "com.apple.mobile.installd", "other"} {
			transfers := map[string]any{"download": map[string]any{"test": true}}
			services := map[string]any{"test": true}
			job := map[string]any{"Label": label, "RunAtLoad": true, "KeepAlive": true, "MachServices": services,
				"LaunchEvents": map[string]any{urlSessionEvent: transfers, "com.apple.xpc.activity": map[string]any{"timer": true}}}
			jobs := map[string]any{"job": job}
			doc := map[string]any{"LaunchDaemons": jobs}
			pruneLaunchdDocFor(doc, watch)
			pruneLaunchdDocFor(doc, watch)
			if watch && jobs["job"] == nil {
				continue
			}
			if !watch && label == "com.apple.akd" {
				if job["RunAtLoad"] != false || job["KeepAlive"] != nil ||
					!reflect.DeepEqual(job["MachServices"], services) || job["LaunchEvents"] != nil {
					t.Errorf("akd must be strictly on demand and keep its Mach services")
				}
				continue
			}
			if job["RunAtLoad"] != nil || job["KeepAlive"] != nil || !reflect.DeepEqual(job["MachServices"], services) {
				t.Errorf("lifecycle changed for %s", label)
			}
			if watch || label == "other" {
				if job["LaunchEvents"] != nil {
					t.Errorf("unexpected event for %s", label)
				}
			} else if !reflect.DeepEqual(job["LaunchEvents"], map[string]any{urlSessionEvent: transfers}) {
				t.Errorf("transfer event missing for %s", label)
			}
		}
	}
}
