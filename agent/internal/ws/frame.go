// Package ws is a minimal RFC 6455 WebSocket server.
//
// Go's stdlib has no WebSocket, and the usual answer is gorilla/websocket or
// nhooyr/websocket. We implement it instead, because this agent's whole
// premise is "a few MB, no dependencies, no third-party licence" and the
// subset we need is small: a server-side handshake, text frames, and the
// control frames needed to stay well behaved.
//
// Deliberately NOT implemented, because the protocol this agent speaks never
// uses them: client mode, extensions (permessage-deflate), and subprotocol
// negotiation. Fragmented messages ARE handled, because a browser may split a
// large print payload across frames and a 5MB label PDF makes that likely.
package ws

import (
	"encoding/binary"
	"errors"
	"io"
)

type opcode byte

const (
	opContinuation opcode = 0x0
	opText         opcode = 0x1
	opBinary       opcode = 0x2
	opClose        opcode = 0x8
	opPing         opcode = 0x9
	opPong         opcode = 0xA
)

// maxMessageSize caps a single assembled message. Print payloads are the
// large case here: a marketplace shipping-label PDF arrives base64-encoded,
// so a 5MB PDF is ~6.7MB on the wire. 32MB leaves generous headroom while
// still refusing a malicious client trying to exhaust memory.
const maxMessageSize = 32 << 20

// maxFramePayload caps one frame. A browser will not send frames this large,
// so anything bigger is either a bug or an attack.
const maxFramePayload = 16 << 20

var errFrameTooLarge = errors.New("ws: frame payload exceeds limit")

type frame struct {
	fin    bool
	op     opcode
	masked bool
	data   []byte
}

// readFrame reads one frame. Per RFC 6455 §5.1 every client-to-server frame
// MUST be masked; an unmasked one is a protocol error we refuse rather than
// tolerate, because accepting it is a known proxy-poisoning vector.
func readFrame(r io.Reader) (frame, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return frame{}, err
	}

	f := frame{
		fin:    hdr[0]&0x80 != 0,
		op:     opcode(hdr[0] & 0x0F),
		masked: hdr[1]&0x80 != 0,
	}

	// RSV1-3 must be zero: we negotiate no extensions, so a set bit means the
	// peer is speaking something we did not agree to.
	if hdr[0]&0x70 != 0 {
		return frame{}, errors.New("ws: reserved bits set but no extension negotiated")
	}

	length := uint64(hdr[1] & 0x7F)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return frame{}, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return frame{}, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}

	if length > maxFramePayload {
		return frame{}, errFrameTooLarge
	}

	// A control frame cannot be fragmented and cannot exceed 125 bytes
	// (RFC 6455 §5.5). Enforcing it keeps the close/ping paths simple.
	if f.op >= opClose {
		if !f.fin {
			return frame{}, errors.New("ws: fragmented control frame")
		}
		if length > 125 {
			return frame{}, errors.New("ws: oversized control frame")
		}
	}

	var mask [4]byte
	if f.masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return frame{}, err
		}
	} else {
		return frame{}, errors.New("ws: client frame was not masked")
	}

	if length > 0 {
		f.data = make([]byte, length)
		if _, err := io.ReadFull(r, f.data); err != nil {
			return frame{}, err
		}
		for i := range f.data {
			f.data[i] ^= mask[i&3]
		}
	}

	return f, nil
}

// writeFrame writes a single unfragmented server frame. Server-to-client
// frames are never masked (RFC 6455 §5.1).
func writeFrame(w io.Writer, op opcode, payload []byte) error {
	hdr := make([]byte, 0, 10)
	hdr = append(hdr, 0x80|byte(op)) // FIN set: we never fragment our replies

	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, byte(n))
	case n <= 0xFFFF:
		hdr = append(hdr, 126, 0, 0)
		binary.BigEndian.PutUint16(hdr[len(hdr)-2:], uint16(n))
	default:
		hdr = append(hdr, 127, 0, 0, 0, 0, 0, 0, 0, 0)
		binary.BigEndian.PutUint64(hdr[len(hdr)-8:], uint64(n))
	}

	if _, err := w.Write(hdr); err != nil {
		return err
	}
	if n > 0 {
		if _, err := w.Write(payload); err != nil {
			return err
		}
	}
	return nil
}

// closePayload builds a Close frame body: a 2-byte big-endian status code
// followed by an optional UTF-8 reason.
func closePayload(code uint16, reason string) []byte {
	b := make([]byte, 2, 2+len(reason))
	binary.BigEndian.PutUint16(b, code)
	return append(b, reason...)
}
