// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/blacktop/go-plist"
)

const setupPreferences = "com.apple.purplebuddy.plist"

func setupCmd(args []string) error {
	flags := flag.NewFlagSet("setup", flag.ContinueOnError)
	path := flags.String("root", "", "the stopped iOS or iPadOS root")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *path == "" || flags.NArg() != 0 {
		return fmt.Errorf("usage: fwprep setup -root DIR")
	}
	return reopenSetup(*path)
}

// Re-enter the local Setup Assistant. Leave other preferences, activation
// records and user files alone. The guest must be stopped before editing its prefs.
func reopenSetup(path string) error {
	switch productName(path) {
	case "iPhone OS", "iOS", "iPadOS", "iPad OS":
	default:
		return fmt.Errorf("setup requires an iOS or iPadOS root")
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer root.Close()
	prefs, err := root.OpenRoot("private/var/mobile/Library/Preferences")
	if err != nil {
		return err
	}
	defer prefs.Close()

	info, err := prefs.Lstat(setupPreferences)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular preference file", setupPreferences)
	}
	raw, err := prefs.ReadFile(setupPreferences)
	if err != nil {
		return err
	}
	var doc map[string]any
	if _, err := plist.Unmarshal(raw, &doc); err != nil {
		return err
	}
	if doc == nil {
		return fmt.Errorf("%s has no preference dictionary", setupPreferences)
	}
	changed := false
	for _, key := range []string{"ForceNoBuddy", "SetupDone", "SetupFinishedAllSteps", "SetupState", "SetupLastExit", "SetupVersion"} {
		if _, present := doc[key]; present {
			delete(doc, key)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	raw, err = plist.Marshal(doc, plist.BinaryFormat)
	if err != nil {
		return err
	}
	id, err := randomUUID()
	if err != nil {
		return err
	}
	temp := ".setup-" + id
	out, err := prefs.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, info.Mode().Perm())
	if err != nil {
		return err
	}
	defer prefs.Remove(temp)
	_, writeErr := out.Write(raw)
	closeErr := out.Close()
	if writeErr != nil {
		return writeErr
	}
	if closeErr != nil {
		return closeErr
	}
	return prefs.Rename(temp, setupPreferences)
}
