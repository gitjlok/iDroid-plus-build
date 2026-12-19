// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/blacktop/go-plist"
)

// This report describes launchd configuration, not process health. Print only
// fixed labels, booleans and counts. Never serialize any values from a job.
func reportStoreJobs(root string, out io.Writer) error {
	dir, err := os.OpenRoot(root)
	if err != nil {
		return fmt.Errorf("cannot open guest root")
	}
	defer dir.Close()
	read := func(name string) (map[string]any, error) {
		file, err := dir.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		const limit = 16 << 20
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
			return nil, fmt.Errorf("invalid job file")
		}
		b, err := io.ReadAll(io.LimitReader(file, limit+1))
		if err != nil || len(b) > limit {
			return nil, fmt.Errorf("cannot read job file")
		}
		var doc map[string]any
		_, err = plist.Unmarshal(b, &doc)
		return doc, err
	}
	cache, err := read("System/Library/xpc/launchd.plist")
	if err != nil {
		return fmt.Errorf("cannot read job cache")
	}
	jobs, ok := cache["LaunchDaemons"].(map[string]any)
	if !ok {
		return fmt.Errorf("no job dictionary")
	}
	disabled, err := read("private/var/db/com.apple.xpc.launchd/disabled.plist")
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("cannot read job overrides")
	}
	byLabel := make(map[string]map[string]any)
	const concurrent = "com.apple.SecureBackupDaemon.concurrent"
	var concurrentService bool
	for _, value := range jobs {
		job, _ := value.(map[string]any)
		if label, ok := job["Label"].(string); ok {
			byLabel[label] = job
			services, _ := job["MachServices"].(map[string]any)
			if _, found := services[concurrent]; found {
				concurrentService = true
			}
		}
	}
	for _, label := range []string{
		"com.apple.accountsd", "com.apple.appleaccountd", "com.apple.appleidsetupd", "com.apple.akd",
		"com.apple.cloudd", "com.apple.bird", "com.apple.cloudphotod", "com.apple.SecureBackupDaemon",
		"com.apple.ckdiscretionaryd", "com.apple.ind", "com.apple.familycircled", "com.apple.apsd",
		"com.apple.cdpd", "com.apple.appstored", "com.apple.amsaccountsd", "com.apple.amsengagementd",
		"com.apple.itunesstored", "com.apple.jetpackassetd", "com.apple.storekitd",
		"com.apple.networkserviceproxy", "com.apple.nsurlsessiond", "com.apple.trustd",
		"com.apple.securityd", "com.apple.askpermissiond", "com.apple.frauddefensed",
		"com.apple.installcoordinationd", "com.apple.mobile.installd", "com.apple.containermanagerd",
		"com.apple.lsd", "com.apple.fairplayd.H2", "com.apple.fairplayd.A2",
		"dev.idroid.dns", "dev.idroid.installd", "dev.idroid.anisetted",
	} {
		job := byLabel[label]
		services, _ := job["MachServices"].(map[string]any)
		events, _ := job["LaunchEvents"].(map[string]any)
		transfers, _ := events[urlSessionEvent].(map[string]any)
		off, ok := disabled[label].(bool)
		if !ok {
			off, _ = job["Disabled"].(bool)
		}
		if _, err := fmt.Fprintf(out, "%s present=%t disabled=%t mach=%d urlsession=%d\n",
			label, job != nil, off, len(services), len(transfers)); err != nil {
			return err
		}
	}
	// A service advertised by another job does not need its own daemon.
	_, err = fmt.Fprintf(out, "%s job=%t mach_service=%t\n", concurrent, byLabel[concurrent] != nil, concurrentService)
	return err
}
