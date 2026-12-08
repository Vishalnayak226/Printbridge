package agent

import (
	"encoding/json"
	"errors"
	"testing"

	"printbridge/agent/internal/print"
	"printbridge/agent/internal/ws"
)

// countingBackend records what reached the spooler and can say not ready.
type countingBackend struct {
	fakeBackend
	notReady error
	raw      int
}

func (c *countingBackend) PrintRaw(string, string, []byte) error { c.raw++; return nil }
func (c *countingBackend) Ready(string) error                    { return c.notReady }

var _ print.ReadyChecker = (*countingBackend)(nil)

func printCall(t *testing.T) *ws.Request {
	t.Helper()
	params, _ := json.Marshal(map[string]interface{}{
		"printer": map[string]string{"name": "LD0801 Label Printer"},
		"options": map[string]interface{}{"copies": 2},
		"data":    []map[string]string{{"type": "raw", "format": "command", "flavor": "plain", "data": "SIZE 50 mm,25 mm\r\n"}},
	})
	return &ws.Request{Call: "print", Params: params}
}

// A printer that is off or unplugged gets nothing: the job is refused with the
// reason, so it cannot wait in the queue and come out later.
func TestPrintRefusedWhenPrinterNotReady(t *testing.T) {
	off := errors.New(`The printer "LD0801 Label Printer" is off or unplugged.`)
	b := &countingBackend{notReady: off}
	err := (&Agent{Printer: b}).print(printCall(t))
	if err == nil || err.Error() != off.Error() {
		t.Fatalf("got %v, want the not-ready reason", err)
	}
	if b.raw != 0 {
		t.Fatalf("%d jobs reached the spooler for a printer that is off", b.raw)
	}
}

func TestPrintGoesThroughWhenReady(t *testing.T) {
	b := &countingBackend{}
	if err := (&Agent{Printer: b}).print(printCall(t)); err != nil {
		t.Fatal(err)
	}
	if b.raw != 2 {
		t.Fatalf("got %d jobs, want 2 copies", b.raw)
	}
}

// A backend that cannot check prints as before.
func TestPrintWithoutReadyCheck(t *testing.T) {
	if err := (&Agent{Printer: fakeBackend{}}).print(printCall(t)); err != nil {
		t.Fatal(err)
	}
}
