// Command pbsign makes and uses the PrintBridge release key.
//
// Agents built with the public key (installer/build.ps1 embeds it) replace
// themselves with any newer installer whose update file this key signed. The
// private key never goes into a repository: it lives in the release
// machine's user folder, %USERPROFILE%\.printbridge, and should be backed up
// somewhere safe. Losing it means installed agents can no longer update
// themselves; each PC then needs one manual install of a build with a new key.
//
//	pbsign keygen                        create the key (once; never overwrites)
//	pbsign pubkey                        print the public key, base64
//	pbsign sign -installer F -version V  write the update file beside F
//	pbsign verify -installer F           check the update file beside F
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"printbridge/agent/internal/update"
)

const keyFile = "release-key.pem"

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	dir := fs.String("dir", defaultDir(), "folder holding "+keyFile)
	installer := fs.String("installer", "", "the installer .exe")
	version := fs.String("version", "", "the installer's PrintBridge version, such as 0.3.0")
	out := fs.String("out", "", "update file to write or read (default: printbridge-update.json beside the installer)")
	_ = fs.Parse(args)

	manifestPath := func() string {
		if *out != "" {
			return *out
		}
		return filepath.Join(filepath.Dir(*installer), "printbridge-update.json")
	}

	var err error
	switch cmd {
	case "keygen":
		err = keygen(*dir)
	case "pubkey":
		var key ed25519.PrivateKey
		if key, err = loadKey(*dir); err == nil {
			fmt.Println(base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)))
		}
	case "sign":
		if *installer == "" || *version == "" {
			usage()
		}
		err = sign(*dir, *installer, *version, manifestPath())
	case "verify":
		if *installer == "" {
			usage()
		}
		err = verify(*dir, *installer, manifestPath())
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "pbsign:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: pbsign keygen | pubkey | sign -installer F -version V | verify -installer F  [-dir D] [-out F]")
	os.Exit(2)
}

func defaultDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".printbridge"
	}
	return filepath.Join(home, ".printbridge")
}

func keygen(dir string) error {
	path := filepath.Join(dir, keyFile)
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s already exists; a new key would stop every installed agent updating", path)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Printf("created %s - back it up; it is the only key installed agents accept\n", path)
	fmt.Println(base64.StdEncoding.EncodeToString(key.Public().(ed25519.PublicKey)))
	return nil
}

func loadKey(dir string) (ed25519.PrivateKey, error) {
	path := filepath.Join(dir, keyFile)
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("no release key (%w); run: pbsign keygen", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("%s is not a PEM key", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%s is not an Ed25519 key", path)
	}
	return key, nil
}

func fileSum(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return n, hex.EncodeToString(h.Sum(nil)), err
}

func sign(dir, installer, version, out string) error {
	key, err := loadKey(dir)
	if err != nil {
		return err
	}
	size, sum, err := fileSum(installer)
	if err != nil {
		return err
	}
	m := update.Manifest{Product: "PrintBridge", Version: version, File: filepath.Base(installer), Size: size, SHA256: sum}
	update.Sign(key, &m)
	if err := update.Verify(key.Public().(ed25519.PublicKey), m); err != nil {
		return err
	}
	data, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(out, append(data, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("signed %s %s -> %s\n", m.File, version, out)
	return nil
}

func verify(dir, installer, manifest string) error {
	key, err := loadKey(dir)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(manifest)
	if err != nil {
		return err
	}
	var m update.Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	if err := update.Verify(key.Public().(ed25519.PublicKey), m); err != nil {
		return err
	}
	size, sum, err := fileSum(installer)
	if err != nil {
		return err
	}
	if size != m.Size || sum != m.SHA256 || filepath.Base(installer) != m.File {
		return errors.New("the installer does not match its update file; sign it again")
	}
	fmt.Printf("ok: %s %s\n", m.File, m.Version)
	return nil
}
