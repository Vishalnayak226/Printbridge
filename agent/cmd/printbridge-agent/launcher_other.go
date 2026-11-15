//go:build !darwin

package main

// runLauncherIfApp is macOS-only (see launcher_darwin.go); elsewhere the
// program always runs as the agent.
func runLauncherIfApp() bool { return false }
