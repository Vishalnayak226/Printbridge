//go:build windows

package print

// Where to find a headless renderer on Windows. Edge ships with every
// supported Windows build, so the first entry almost always matches; Chrome
// on PATH covers machines where an administrator removed Edge.
func browserCandidates() []string {
	return []string{
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
		`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
	}
}

var browserPathNames = []string{"msedge.exe", "chrome.exe"}
