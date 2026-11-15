//go:build windows

package update

import (
	"os/exec"
	"syscall"
)

// osInstall starts the NSIS installer silently (/S), detached from the agent
// so it keeps running when the agent stops. The installer stops any agent
// still running, replaces the files and starts the new agent.
var osInstall = func(path string) error {
	const detachedProcess = 0x00000008
	cmd := exec.Command(path, "/S")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: detachedProcess | syscall.CREATE_NEW_PROCESS_GROUP,
		HideWindow:    true,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
