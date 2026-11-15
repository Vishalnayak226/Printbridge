package ws

import "encoding/json"

// Request is one inbound call.
//
// Params stays as raw JSON so each handler can decode its own shape, and so
// re-serialising for signature verification is never necessary - see
// auth.Verify, which needs the ORIGINAL bytes, not a round-tripped copy.
type Request struct {
	Call      string          `json:"call"`
	Params    json.RawMessage `json:"params"`
	Timestamp int64           `json:"timestamp"`
	UID       string          `json:"uid"`
	Signature string          `json:"signature"`
	SignAlgo  string          `json:"signAlgorithm"`
	Position  json.RawMessage `json:"position"`

	// Certificate arrives on its own call rather than as a field; kept here
	// because some clients send it inline on the first privileged message.
	Certificate string `json:"certificate"`
}

// Response mirrors what the reference client expects back.
//
// The shape is dictated by the existing client: it resolves on
// result/callback and rejects on error, keyed by uid. Renaming any of these
// breaks every page already written against QZ Tray, which is the one thing
// this agent must not do.
type Response struct {
	UID    string      `json:"uid"`
	Result interface{} `json:"result,omitempty"`
	Error  string      `json:"error,omitempty"`
}

// Event is an unsolicited push, used by the status listeners. It carries no
// uid because no call is awaiting it.
type Event struct {
	Type string      `json:"type"`
	Data interface{} `json:"data,omitempty"`
}

// unsignedCalls are accepted without a signature.
//
// This list is security-critical and is intentionally a closed allowlist
// rather than a denylist: anything not named here requires a valid signature.
// It mirrors the reference client's own set - getVersion plus teardown and
// read-only calls that cannot act on the machine.
var unsignedCalls = map[string]bool{
	"getVersion":               true,
	"websocket.getNetworkInfo": true,
	"printers.getStatus":       true,
	"printers.stopListening":   true,
	"usb.isClaimed":            true,
	"usb.closeStream":          true,
	"usb.releaseDevice":        true,
	"hid.stopListening":        true,
	"hid.isClaimed":            true,
	"hid.closeStream":          true,
	"hid.releaseDevice":        true,
	"serial.closePort":         true,
	"file.stopListening":       true,
}

// RequiresSignature reports whether a call must carry a valid signature.
func RequiresSignature(call string) bool { return !unsignedCalls[call] }
