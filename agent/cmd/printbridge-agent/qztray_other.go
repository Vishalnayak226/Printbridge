//go:build !windows

package main

// qzTrayInstalled is Windows-only: the marketplace packing PCs that run both
// programs are Windows, and the macOS launcher checks the first default port.
func qzTrayInstalled() bool { return false }
