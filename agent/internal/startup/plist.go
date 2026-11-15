package startup

import (
	"bytes"
	"encoding/xml"
)

// LaunchAgentLabel identifies PrintBridge to macOS's launchd. It is also the
// plist's file name, so an existing install can always be found and replaced.
const LaunchAgentLabel = "com.printbridge.agent"

// launchAgentPlist renders the macOS LaunchAgent that keeps PrintBridge
// running for the logged-in user.
//
//   - RunAtLoad starts it at login (and when first loaded).
//   - KeepAlive restarts it if it ever exits or crashes - the macOS build has
//     no menu-bar icon (that needs Apple's own toolchain), so there is no
//     "Quit" an operator could click by mistake; it simply stays up.
//   - ProcessType Interactive stops macOS from throttling it as background
//     work, which would add a visible delay before each label prints.
//
// Kept platform-neutral so it is unit-tested on every OS; only the code that
// writes and loads it is macOS-only.
func launchAgentPlist(program string, args []string, logPath string) []byte {
	var b bytes.Buffer
	esc := func(s string) {
		_ = xml.EscapeText(&b, []byte(s))
	}

	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>`)
	esc(LaunchAgentLabel)
	b.WriteString(`</string>
	<key>ProgramArguments</key>
	<array>
		<string>`)
	esc(program)
	b.WriteString("</string>\n")
	for _, a := range args {
		b.WriteString("\t\t<string>")
		esc(a)
		b.WriteString("</string>\n")
	}
	b.WriteString(`	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ProcessType</key>
	<string>Interactive</string>
`)
	if logPath != "" {
		// Anything printed before the agent opens its own log - a crash at
		// start-up, say - lands here instead of vanishing.
		b.WriteString("\t<key>StandardErrorPath</key>\n\t<string>")
		esc(logPath)
		b.WriteString("</string>\n")
	}
	b.WriteString("</dict>\n</plist>\n")
	return b.Bytes()
}
