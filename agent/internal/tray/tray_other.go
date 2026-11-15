//go:build !windows

package tray

import "errors"

// No notification-area icon outside Windows. A macOS menu-bar icon needs
// AppKit, which means cgo and Apple's SDK - so a Mac to build on. The macOS
// build runs without one; its status is shown by double-clicking the app
// (see cmd/printbridge-agent/launcher_darwin.go).

// ErrUnsupported is returned by Run on platforms with no tray.
var ErrUnsupported = errors.New("tray: not available on this platform")

// Tray is a placeholder so callers compile unchanged everywhere.
type Tray struct{}

func Supported() bool                                          { return false }
func Run(tooltip, status string, onQuit func()) (*Tray, error) { return nil, ErrUnsupported }
func (t *Tray) SetStatus(tooltip, status string)               {}
func (t *Tray) Stop()                                          {}
func Notice(title, text string)                                {}
func AskSupported() bool                                       { return false }
func Ask(title, text string) bool                              { return false }
