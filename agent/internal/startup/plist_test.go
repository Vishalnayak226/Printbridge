package startup

import (
	"encoding/xml"
	"strings"
	"testing"
)

// TestLaunchAgentPlist checks the generated plist is well-formed XML and
// carries what launchd needs - on Windows, where launchd cannot be asked.
func TestLaunchAgentPlist(t *testing.T) {
	// A path with characters that must be escaped, as a Mac user's name can be.
	prog := "/Users/R&D Team/Library/Application Support/PrintBridge/printbridge-agent"
	out := launchAgentPlist(prog, []string{"-url", "https://erp.acme.com/?a=1&b=<2>"}, "/tmp/pb.log")

	// Well-formed? Walk every token; any syntax error fails the test.
	dec := xml.NewDecoder(strings.NewReader(string(out)))
	dec.Strict = true
	dec.Entity = xml.HTMLEntity
	var strs []string
	inString := false
	for {
		tok, err := dec.Token()
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("plist is not well-formed XML: %v\n%s", err, out)
		}
		switch v := tok.(type) {
		case xml.StartElement:
			inString = v.Name.Local == "string"
		case xml.EndElement:
			inString = false
		case xml.CharData:
			if inString {
				strs = append(strs, string(v))
			}
		}
	}

	for _, want := range []string{LaunchAgentLabel, prog, "-url", "https://erp.acme.com/?a=1&b=<2>", "/tmp/pb.log"} {
		found := false
		for _, s := range strs {
			if s == want {
				found = true
			}
		}
		if !found {
			t.Errorf("plist does not round-trip %q; strings were %q", want, strs)
		}
	}
	for _, key := range []string{"<key>RunAtLoad</key>", "<key>KeepAlive</key>", "<key>ProgramArguments</key>"} {
		if !strings.Contains(string(out), key) {
			t.Errorf("plist is missing %s", key)
		}
	}
}
