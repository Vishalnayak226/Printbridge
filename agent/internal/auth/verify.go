// Package auth verifies that a privileged call really came from a site we
// trust, using the same scheme QZ Tray uses so existing server signers work
// unchanged.
package auth

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
)

var (
	ErrNoCertificate = errors.New("auth: no certificate presented for this connection")
	ErrUntrusted     = errors.New("auth: certificate is not trusted")
	ErrBadSignature  = errors.New("auth: signature does not verify")
)

// SignedString rebuilds the exact byte sequence the client hashed.
//
// THIS FUNCTION IS THE WHOLE BALLGAME. The browser computes
//
//	JSON.stringify({ call: ..., params: ..., timestamp: ... })
//
// and the server signs the SHA-256 hex of that string. If we reconstruct it
// even one byte differently, every signature fails and printing degrades to
// "it prompts every time" with nothing in any log to explain why.
//
// So the bytes are assembled by hand rather than via json.Marshal on a
// struct, for three specific reasons:
//
//  1. Key ORDER must be call, params, timestamp. Go's encoder follows struct
//     field order, which works, but silently depends on nobody reordering
//     the fields during a later refactor.
//  2. Go's encoder HTML-escapes <, > and & into <, >, & by
//     default. JSON.stringify does not. An HTML print payload would break
//     instantly, and only for HTML - the worst kind of bug to find.
//  3. params must be passed through VERBATIM. It is the raw bytes the client
//     sent, so re-encoding risks reordering object keys or renormalising
//     numbers. json.RawMessage preserves them exactly.
func SignedString(call string, params json.RawMessage, timestamp int64) ([]byte, error) {
	// A plain call name needs no escaping, but go through the encoder anyway
	// so an unexpected character cannot produce invalid JSON.
	quotedCall, err := json.Marshal(call)
	if err != nil {
		return nil, err
	}

	// The client sends `params: null` when there are none, never omits it.
	// Treat an absent value as the literal null it would have serialised to.
	p := []byte(params)
	if len(p) == 0 {
		p = []byte("null")
	}

	out := make([]byte, 0, len(quotedCall)+len(p)+40)
	out = append(out, `{"call":`...)
	out = append(out, quotedCall...)
	out = append(out, `,"params":`...)
	out = append(out, p...)
	out = append(out, `,"timestamp":`...)
	out = strconv.AppendInt(out, timestamp, 10)
	out = append(out, '}')
	return out, nil
}

// Verify checks a signature against a presented certificate.
//
// The chain mirrors engines/qz_print.go on the signing side:
//
//	hashHex := lowercase_hex(sha256(signedString))
//	digest  := sha512(utf8_bytes_of(hashHex))     // the HEX STRING, not the raw digest
//	rsa.VerifyPKCS1v15(pub, crypto.SHA512, digest, sig)
//
// The double hash looks redundant and is not: the browser hashes locally so
// only 64 characters ever travel to the server for signing, which keeps a
// 5MB label PDF from being uploaded twice.
func Verify(cert *x509.Certificate, signedString []byte, signatureB64 string) error {
	if cert == nil {
		return ErrNoCertificate
	}

	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("auth: unsupported key type %T (expected RSA)", cert.PublicKey)
	}

	sig, err := base64.StdEncoding.DecodeString(signatureB64)
	if err != nil {
		return fmt.Errorf("auth: signature is not valid base64: %w", err)
	}

	sum := sha256.Sum256(signedString)
	hashHex := hex.EncodeToString(sum[:]) // hex.EncodeToString is lowercase

	digest := sha512.Sum512([]byte(hashHex))

	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA512, digest[:], sig); err != nil {
		return ErrBadSignature
	}
	return nil
}

// ParseCertificatePEM reads the certificate a page presents.
//
// Only the leaf is taken: a page may send a chain, but the signing key is
// always the leaf's, and trust is decided separately by Store.IsTrusted.
func ParseCertificatePEM(pemText string) (*x509.Certificate, error) {
	certs, err := parsePEMChain(pemText)
	if err != nil {
		return nil, err
	}
	if len(certs) == 0 {
		return nil, errors.New("auth: no certificate found in PEM data")
	}
	return certs[0], nil
}
