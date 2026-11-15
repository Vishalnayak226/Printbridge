package main

import (
	"strings"
	"testing"
)

func TestAppleScriptString(t *testing.T) {
	cases := map[string]string{
		`plain`:        `"plain"`,
		`say "hi"`:     `"say \"hi\""`,
		`C:\path`:      `"C:\\path"`,
		"line1\nline2": `"line1\nline2"`,
		"crlf\r\nend":  `"crlf\nend"`,
		`\"`:           `"\\\""`, // backslash then quote: both escaped, in order
	}
	for in, want := range cases {
		if got := appleScriptString(in); got != want {
			t.Errorf("appleScriptString(%q) = %s, want %s", in, got, want)
		}
	}
}

// TestDialogScriptBalancedQuotes: every quote that opens a string must close
// it, or osascript rejects the whole script and the user sees no dialog.
func TestDialogScriptBalancedQuotes(t *testing.T) {
	s := dialogScript("Printing for \"https://erp.acme.com\"\nOK?", []string{"Uninstall", "OK"}, "OK")
	unescaped := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++ // skip the escaped character
		case '"':
			unescaped++
		}
	}
	if unescaped%2 != 0 {
		t.Fatalf("unbalanced quotes in script:\n%s", s)
	}
	if !strings.HasPrefix(s, "activate\n") {
		t.Error("dialog must activate first, or it opens behind other windows")
	}
	if !strings.Contains(s, `buttons {"Uninstall", "OK"}`) || !strings.Contains(s, `default button "OK"`) {
		t.Errorf("buttons not rendered as expected:\n%s", s)
	}
}

func TestParseButtonReturned(t *testing.T) {
	if got := parseButtonReturned("button returned:Uninstall\n"); got != "Uninstall" {
		t.Errorf("got %q", got)
	}
	if got := parseButtonReturned("button returned:OK, gave up:false"); got != "OK" {
		t.Errorf("got %q", got)
	}
	if got := parseButtonReturned(""); got != "" {
		t.Errorf("empty output should give no button, got %q", got)
	}
}
