//go:build windows

package main

import "os"

// qzTrayInstalled looks where QZ Tray's installer puts it: Program Files, or
// Program Files (x86) for an old 32-bit install.
func qzTrayInstalled() bool {
	return qzTrayInstalledIn([]string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)")})
}
