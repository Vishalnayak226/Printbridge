//go:build darwin

package certs

// macOS keychain handling for the local TLS root, through Apple's own
// `security` command-line tool (present on every Mac).
//
// Only needed for an ERP served over https://, exactly as on Windows: an
// http:// deployment never generates or installs a root. Adding a trusted
// root makes macOS ask for the user's password - the Mac equivalent of the
// Windows confirmation - and that prompt is correct and is not bypassed.
//
// The login keychain is used (no -k flag means the default keychain), so no
// administrator rights are needed and the trust is scoped to one user.

import (
	"bytes"
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const securityTool = "/usr/bin/security"

func security(args ...string) (string, error) {
	cmd := exec.Command(securityTool, args...)
	cmd.Env = append(os.Environ(), "LANG=C", "LC_ALL=C")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.String(), err
}

func sha1Hex(der []byte) string {
	sum := sha1.Sum(der)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// ownRootsInKeychain returns the SHA-1 of every PrintBridge root in the user's
// keychains, matched on the full subject.
func ownRootsInKeychain() ([]string, error) {
	// -a all matches, -p print as PEM, -c filter by name (a coarse prefilter;
	// the exact subject check below is what decides).
	out, err := security("find-certificate", "-a", "-p", "-c", ownRootCN)
	if err != nil && !strings.Contains(out, "BEGIN CERTIFICATE") {
		// "could not be found" also exits non-zero; that just means none.
		return nil, nil
	}
	var hashes []string
	rest := []byte(out)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !isOwnRoot(c) {
			continue
		}
		hashes = append(hashes, sha1Hex(block.Bytes))
	}
	return hashes, nil
}

// InstalledInTrustStore reports whether this exact root is in the keychain.
//
// Checked first because adding a root asks for the user's password; doing
// that on every start would teach people to type it without reading.
func InstalledInTrustStore(rootPEM []byte) (bool, error) {
	der, err := firstDER(rootPEM)
	if err != nil {
		return false, err
	}
	want := sha1Hex(der)
	hashes, err := ownRootsInKeychain()
	if err != nil {
		return false, err
	}
	for _, h := range hashes {
		if h == want {
			return true, nil
		}
	}
	return false, nil
}

// InstallInTrustStore adds the root to the login keychain, trusted for SSL.
// macOS asks for the user's password; declining it leaves the root untrusted.
func InstallInTrustStore(rootPEM []byte) error {
	f, err := os.CreateTemp("", "printbridge-root-*.crt")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(rootPEM); err != nil {
		f.Close()
		return err
	}
	f.Close()

	out, err := security("add-trusted-cert", "-r", "trustRoot", "-p", "ssl", f.Name())
	if err != nil {
		return fmt.Errorf("certs: could not add the root to the keychain "+
			"(the password prompt may have been cancelled): %s", strings.TrimSpace(out))
	}
	return nil
}

// RemoveOwnRoots deletes every PrintBridge root from the keychain along with
// its trust settings, and returns how many it removed. Run on uninstall.
func RemoveOwnRoots() (int, error) {
	hashes, err := ownRootsInKeychain()
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, h := range hashes {
		// -Z deletes by exact hash, -t also removes the trust setting.
		if _, err := security("delete-certificate", "-Z", h, "-t"); err == nil {
			removed++
		}
	}
	return removed, nil
}

func firstDER(pemBytes []byte) ([]byte, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Bytes) == 0 {
		return nil, fmt.Errorf("certs: expected a PEM CERTIFICATE block")
	}
	return block.Bytes, nil
}
