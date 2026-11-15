package ws

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// handshakeGUID is the fixed value RFC 6455 §4.2.2 requires be appended to
// Sec-WebSocket-Key before hashing.
const handshakeGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// Conn is an accepted WebSocket connection.
//
// Writes are mutex-guarded because the dispatcher may reply from a worker
// goroutine while a status listener pushes an unsolicited event on the same
// socket - printers.startListening makes that a normal occurrence, not an
// edge case.
type Conn struct {
	raw    net.Conn
	br     *bufio.Reader
	wmu    sync.Mutex
	closed bool
	cmu    sync.Mutex
}

// Accept completes the server-side handshake over an already-hijacked
// connection.
func Accept(w http.ResponseWriter, r *http.Request) (*Conn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return nil, errors.New("ws: not an upgrade request")
	}
	// Connection may be a comma-separated list ("keep-alive, Upgrade").
	if !headerContainsToken(r.Header, "Connection", "upgrade") {
		return nil, errors.New("ws: missing Connection: Upgrade")
	}
	if r.Header.Get("Sec-WebSocket-Version") != "13" {
		return nil, errors.New("ws: unsupported WebSocket version")
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		return nil, errors.New("ws: missing Sec-WebSocket-Key")
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("ws: ResponseWriter does not support hijacking")
	}
	raw, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}

	sum := sha1.Sum([]byte(key + handshakeGUID))
	accept := base64.StdEncoding.EncodeToString(sum[:])

	// Written by hand rather than via ResponseWriter: we already own the
	// socket, and the 101 must not pick up Go's usual response headers.
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"

	if _, err := rw.WriteString(resp); err != nil {
		raw.Close()
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		raw.Close()
		return nil, err
	}

	return &Conn{raw: raw, br: rw.Reader}, nil
}

func headerContainsToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

// ReadMessage returns the next complete text or binary message, transparently
// reassembling fragments and answering control frames.
//
// Ping/Pong and Close are handled here rather than surfaced to the caller:
// the dispatcher has no use for them, and a browser that pings an agent which
// never pongs will drop the socket mid-print.
func (c *Conn) ReadMessage() ([]byte, error) {
	var (
		buf    []byte
		msgOp  opcode
		inFrag bool
	)

	for {
		f, err := readFrame(c.br)
		if err != nil {
			return nil, err
		}

		switch f.op {
		case opPing:
			if err := c.write(opPong, f.data); err != nil {
				return nil, err
			}
			continue

		case opPong:
			// We never send pings, so an unsolicited pong is harmless noise.
			continue

		case opClose:
			// Echo the peer's status code back, as RFC 6455 §5.5.1 asks.
			code := uint16(1000)
			if len(f.data) >= 2 {
				code = uint16(f.data[0])<<8 | uint16(f.data[1])
			}
			_ = c.write(opClose, closePayload(code, ""))
			c.Close()
			return nil, errClosed

		case opText, opBinary:
			if inFrag {
				return nil, errors.New("ws: new data frame while a fragment was open")
			}
			msgOp = f.op
			buf = append(buf, f.data...)
			if f.fin {
				return buf, nil
			}
			inFrag = true

		case opContinuation:
			if !inFrag {
				return nil, errors.New("ws: continuation frame with nothing to continue")
			}
			buf = append(buf, f.data...)
			if len(buf) > maxMessageSize {
				return nil, errors.New("ws: assembled message exceeds limit")
			}
			if f.fin {
				_ = msgOp
				return buf, nil
			}

		default:
			return nil, errors.New("ws: unknown opcode")
		}
	}
}

var errClosed = errors.New("ws: connection closed")

// ErrClosed reports whether err signals an ordinary peer-initiated close,
// which callers should treat as end-of-stream rather than a failure to log.
func ErrClosed(err error) bool { return errors.Is(err, errClosed) }

// WriteText sends one text message.
func (c *Conn) WriteText(b []byte) error { return c.write(opText, b) }

func (c *Conn) write(op opcode, payload []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()

	// A wedged or vanished browser tab must not block a print worker forever.
	_ = c.raw.SetWriteDeadline(time.Now().Add(30 * time.Second))
	defer c.raw.SetWriteDeadline(time.Time{})

	return writeFrame(c.raw, op, payload)
}

// Close shuts the socket down once, idempotently.
func (c *Conn) Close() error {
	c.cmu.Lock()
	defer c.cmu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	return c.raw.Close()
}

// RemoteAddr is used only for logging which page is talking to us.
func (c *Conn) RemoteAddr() string { return c.raw.RemoteAddr().String() }
