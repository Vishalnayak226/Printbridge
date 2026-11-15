//go:build windows

package certs

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"syscall"
	"unsafe"
)

// Windows trust store handling.
//
// The root is installed into the CURRENT USER's Root store, not the machine
// store. That is a deliberate trade:
//
//   - CurrentUser needs no administrator rights, so the agent can set itself
//     up on first run on a locked-down shop PC.
//   - Chrome and Edge read the current user's store, which covers the
//     browsers an ERP is actually used from.
//   - The trust is scoped to one user rather than every account on the PC,
//     which is the smaller blast radius for a locally-generated root.
//
// Firefox keeps its own store and ignores this entirely; it needs the
// enterprise policy ImportEnterpriseRoots, which is an install-time concern.
var (
	crypt32 = syscall.NewLazyDLL("crypt32.dll")

	procCertOpenStore                    = crypt32.NewProc("CertOpenStore")
	procCertCloseStore                   = crypt32.NewProc("CertCloseStore")
	procCertAddEncodedCertificateToStore = crypt32.NewProc("CertAddEncodedCertificateToStore")
	procCertFindCertificateInStore       = crypt32.NewProc("CertFindCertificateInStore")
	procCertFreeCertificateContext       = crypt32.NewProc("CertFreeCertificateContext")
)

const (
	x509AsnEncoding  = 0x00000001
	pkcs7AsnEncoding = 0x00010000
	encodingType     = x509AsnEncoding | pkcs7AsnEncoding

	certStoreProvSystemW       = 10
	certSystemStoreCurrentUser = 1 << 16

	certStoreAddReplaceExisting = 3

	certFindSHA1Hash = 1 << 16 // CERT_FIND_SHA1_HASH
	certCompareShift = 16
)

type cryptHashBlob struct {
	cbData uint32
	pbData *byte
}

// InstalledInTrustStore reports whether the root is already trusted, matched
// by SHA-1 thumbprint.
//
// Checking first matters: adding a root raises a Windows security prompt, and
// re-prompting on every start would train an operator to click through it.
func InstalledInTrustStore(rootPEM []byte) (bool, error) {
	der, err := firstDER(rootPEM)
	if err != nil {
		return false, err
	}

	store, err := openUserRootStore()
	if err != nil {
		return false, err
	}
	defer procCertCloseStore.Call(store, 0)

	sum := sha1.Sum(der)
	blob := cryptHashBlob{cbData: uint32(len(sum)), pbData: &sum[0]}

	ctx, _, _ := procCertFindCertificateInStore.Call(
		store,
		uintptr(encodingType),
		0,
		uintptr(certFindSHA1Hash),
		uintptr(unsafe.Pointer(&blob)),
		0,
	)
	if ctx == 0 {
		return false, nil
	}
	procCertFreeCertificateContext.Call(ctx)
	return true, nil
}

// InstallInTrustStore adds the root to the current user's Root store.
//
// Windows shows a security confirmation the first time. That prompt is
// correct and should not be worked around - a program silently installing a
// trust root is exactly the behaviour a user should be told about.
func InstallInTrustStore(rootPEM []byte) error {
	der, err := firstDER(rootPEM)
	if err != nil {
		return err
	}

	store, err := openUserRootStore()
	if err != nil {
		return err
	}
	defer procCertCloseStore.Call(store, 0)

	r, _, callErr := procCertAddEncodedCertificateToStore.Call(
		store,
		uintptr(encodingType),
		uintptr(unsafe.Pointer(&der[0])),
		uintptr(len(der)),
		uintptr(certStoreAddReplaceExisting),
		0,
	)
	if r == 0 {
		return fmt.Errorf("certs: could not add the root to the trust store "+
			"(the confirmation prompt may have been declined): %v", callErr)
	}
	return nil
}

func openUserRootStore() (uintptr, error) {
	name, err := syscall.UTF16PtrFromString("ROOT")
	if err != nil {
		return 0, err
	}
	store, _, callErr := procCertOpenStore.Call(
		uintptr(certStoreProvSystemW),
		uintptr(encodingType),
		0,
		uintptr(certSystemStoreCurrentUser),
		uintptr(unsafe.Pointer(name)),
	)
	if store == 0 {
		return 0, fmt.Errorf("certs: cannot open the user trust store: %v", callErr)
	}
	return store, nil
}

func firstDER(pemBytes []byte) ([]byte, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("certs: expected a PEM CERTIFICATE block")
	}
	if len(block.Bytes) == 0 {
		return nil, fmt.Errorf("certs: certificate body is empty")
	}
	return block.Bytes, nil
}

var (
	procCertDuplicateCertificateContext = crypt32.NewProc("CertDuplicateCertificateContext")
	procCertDeleteCertificateFromStore  = crypt32.NewProc("CertDeleteCertificateFromStore")
	procCertEnumCertificatesInStore     = crypt32.NewProc("CertEnumCertificatesInStore")
)

// certContext mirrors the head of Win32 CERT_CONTEXT - only the fields used.
type certContext struct {
	dwCertEncodingType uint32
	pbCertEncoded      *byte
	cbCertEncoded      uint32
}

// RemoveOwnRoots deletes every PrintBridge-generated root from the current
// user's trust store, and returns how many it removed.
//
// Called on uninstall so roots do not pile up: each install generates a fresh
// one, and without this every reinstall left another behind (three were found
// on a test machine after a few cycles).
//
// It removes ONLY certificates that are exactly ours - the full subject is
// parsed and compared, not substring-matched - so a user's own certificate
// that merely mentions the name is never touched. Windows asks the user to
// confirm each removal from the Root store, which is correct.
func RemoveOwnRoots() (int, error) {
	store, err := openUserRootStore()
	if err != nil {
		return 0, err
	}
	defer procCertCloseStore.Call(store, 0)

	removed := 0
	var prev uintptr
	for {
		// Enumerating with the previous context frees that context, so the
		// loop owns exactly one at a time.
		ctx, _, _ := procCertEnumCertificatesInStore.Call(store, prev)
		if ctx == 0 {
			break
		}
		prev = ctx

		// go vet flags this uintptr->Pointer conversion. It is safe: CryptoAPI
		// owns this memory, outside the Go heap, so the GC never moves or frees
		// it. Same reasoning as call() in internal/print/winrt_windows.go.
		cc := (*certContext)(unsafe.Pointer(ctx))
		der := unsafe.Slice(cc.pbCertEncoded, cc.cbCertEncoded)
		cert, err := x509.ParseCertificate(der)
		if err != nil || !isOwnRoot(cert) {
			continue
		}

		// Delete a DUPLICATE: deleting frees the context it is given, and the
		// enumeration still needs `ctx` to find the next certificate.
		dup, _, _ := procCertDuplicateCertificateContext.Call(ctx)
		if dup == 0 {
			continue
		}
		if r, _, _ := procCertDeleteCertificateFromStore.Call(dup); r != 0 {
			removed++
		}
	}
	return removed, nil
}
