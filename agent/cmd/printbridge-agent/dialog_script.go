package main

import "strings"

// appleScriptString quotes s as an AppleScript string literal.
//
// AppleScript string literals understand \\, \" and \n escapes. A quote left
// unescaped would end the string early - harmless here since the text is our
// own, but it would turn a friendly message into an osascript syntax error and
// the user would see nothing at all.
func appleScriptString(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\r\n", `\n`, "\n", `\n`, "\r", `\n`)
	return `"` + r.Replace(s) + `"`
}

// dialogScript builds the AppleScript for a macOS dialog box. The first line
// brings the dialog to the front: an app with no Dock icon (LSUIElement, as
// PrintBridge.app is) would otherwise open it behind whatever window the user
// was looking at, and it would seem as if nothing happened.
//
// Kept platform-neutral so its escaping is unit-tested on every OS.
func dialogScript(text string, buttons []string, defaultButton string) string {
	quoted := make([]string, len(buttons))
	for i, b := range buttons {
		quoted[i] = appleScriptString(b)
	}
	return "activate\n" +
		"display dialog " + appleScriptString(text) +
		` with title "PrintBridge"` +
		" buttons {" + strings.Join(quoted, ", ") + "}" +
		" default button " + appleScriptString(defaultButton) +
		" with icon note"
}

// parseButtonReturned reads osascript's answer, "button returned:OK".
func parseButtonReturned(out string) string {
	const prefix = "button returned:"
	for _, part := range strings.Split(strings.TrimSpace(out), ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, prefix) {
			return strings.TrimPrefix(part, prefix)
		}
	}
	return ""
}
