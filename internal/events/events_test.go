package events

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// builder assembles raw ring buffer samples the same way the eBPF programs
// do (see ebpf/kernelwatch.h).
func header(typ Type, pid, ppid, uid uint32, ts int64, ret int32, flags uint32) []byte {
	b := make([]byte, HeaderSize)
	le := binary.LittleEndian
	le.PutUint32(b[0:4], uint32(typ))
	le.PutUint32(b[4:8], pid)
	le.PutUint32(b[8:12], ppid)
	le.PutUint32(b[12:16], uid)
	le.PutUint64(b[16:24], uint64(ts))
	le.PutUint32(b[24:28], uint32(ret))
	le.PutUint32(b[28:32], flags)
	return b
}

func putCString(b []byte, s string) {
	copy(b, s) // zero filled, so the string stays NUL terminated
}

func execSample() []byte {
	b := append(header(TypeExec, 2201, 1, 33, 123456789, 0, 0), make([]byte, ExecSize-HeaderSize)...)
	putCString(b[32:48], "nginx")
	putCString(b[48:176], "/bin/sh")
	putCString(b[176:368], "sh")
	return b
}

func fileSample(typ Type, comm, path string, flags uint32) []byte {
	b := append(header(typ, 4100, 4000, 1000, 555, 0, flags), make([]byte, FileSize-HeaderSize)...)
	putCString(b[32:48], comm)
	putCString(b[48:304], path)
	return b
}

func netSample(typ Type, comm string, family uint16, port uint16, addr []byte) []byte {
	b := append(header(typ, 6001, 1, 1000, 999, 0, 0), make([]byte, NetSize-HeaderSize)...)
	le := binary.LittleEndian
	putCString(b[32:48], comm)
	le.PutUint16(b[48:50], family)
	le.PutUint16(b[50:52], port)
	copy(b[52:68], addr)
	return b
}

func TestDecodeExec(t *testing.T) {
	ev, err := Decode(execSample())
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if ev.Type != TypeExec || ev.PID != 2201 || ev.PPID != 1 || ev.UID != 33 || ev.TsNs != 123456789 {
		t.Fatalf("unexpected header: %+v", ev)
	}
	if ev.Comm != "nginx" || ev.Filename != "/bin/sh" || ev.Argv != "sh" {
		t.Fatalf("unexpected strings: %+v", ev)
	}
}

func TestDecodeFile(t *testing.T) {
	for _, typ := range []Type{TypeFileOpen, TypeFileCreate, TypeFileUnlink} {
		ev, err := Decode(fileSample(typ, "bash", "/etc/cron.d/x", 0o241))
		if err != nil {
			t.Fatalf("%s: %v", typ, err)
		}
		if ev.Type != typ || ev.Comm != "bash" || ev.Path != "/etc/cron.d/x" || ev.Flags != 0o241 {
			t.Fatalf("%s: unexpected event %+v", typ, ev)
		}
	}
}

func TestDecodeNet(t *testing.T) {
	ev, err := Decode(netSample(TypeNetConnect, "curl", 2, 4444, []byte{198, 51, 100, 23}))
	if err != nil {
		t.Fatalf("v4: %v", err)
	}
	if ev.Addr != "198.51.100.23" || ev.Port != 4444 || ev.Family != 2 {
		t.Fatalf("v4: unexpected event %+v", ev)
	}
	v6 := []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
	ev, err = Decode(netSample(TypeNetAccept, "sshd", 10, 22, v6))
	if err != nil {
		t.Fatalf("v6: %v", err)
	}
	if ev.Addr != "2001:db8::1" || ev.Port != 22 || ev.Family != 10 {
		t.Fatalf("v6: unexpected event %+v", ev)
	}
}

func TestDecodeCapModulePriv(t *testing.T) {
	le := binary.LittleEndian

	capB := append(header(TypeCapCheck, 5001, 1, 1000, 1, 0, 0), make([]byte, CapSize-HeaderSize)...)
	putCString(capB[32:48], "python3")
	le.PutUint32(capB[48:52], 21)
	ev, err := Decode(capB)
	if err != nil || ev.Cap != 21 || ev.Comm != "python3" {
		t.Fatalf("cap: ev=%+v err=%v", ev, err)
	}

	modB := append(header(TypeModuleLoad, 4100, 1, 0, 2, 0, 1), make([]byte, ModuleSize-HeaderSize)...)
	putCString(modB[32:48], "dropper")
	putCString(modB[48:104], "rootkit")
	ev, err = Decode(modB)
	if err != nil || ev.Module != "rootkit" || ev.Comm != "dropper" || ev.Flags != 1 {
		t.Fatalf("module: ev=%+v err=%v", ev, err)
	}

	privB := append(header(TypePrivChange, 7000, 1, 1000, 3, 0, 0), make([]byte, PrivSize-HeaderSize)...)
	putCString(privB[32:48], "sh")
	le.PutUint32(privB[48:52], 1000)
	le.PutUint32(privB[52:56], 0)
	ev, err = Decode(privB)
	if err != nil || ev.Comm != "sh" || ev.OldUID != 1000 || ev.NewUID != 0 {
		t.Fatalf("priv: ev=%+v err=%v", ev, err)
	}
}

func TestDecodeShortSample(t *testing.T) {
	if _, err := Decode(make([]byte, 8)); !errors.Is(err, ErrShortSample) {
		t.Fatalf("short header: got %v, want ErrShortSample", err)
	}
	// Header says exec, but the sample is truncated to a file-sized buffer.
	raw := append(header(TypeExec, 1, 1, 0, 0, 0, 0), make([]byte, FileSize-HeaderSize)...)
	if _, err := Decode(raw); !errors.Is(err, ErrShortSample) {
		t.Fatalf("short body: got %v, want ErrShortSample", err)
	}
}

func TestDecodeUnknownType(t *testing.T) {
	raw := append(header(Type(42), 1, 1, 0, 0, 0, 0), make([]byte, 128)...)
	if _, err := Decode(raw); !errors.Is(err, ErrUnknownType) {
		t.Fatalf("got %v, want ErrUnknownType", err)
	}
}

func TestDecodeEmptyRingBuffer(t *testing.T) {
	// KernelWatch normally never sees an empty sample, but the decoder
	// must not panic if the ring buffer ever delivers one.
	if _, err := Decode(nil); !errors.Is(err, ErrShortSample) {
		t.Fatalf("got %v, want ErrShortSample", err)
	}
}

func TestTypeJSONRoundTrip(t *testing.T) {
	ev, err := Decode(execSample())
	if err != nil {
		t.Fatal(err)
	}
	ev.Label = "malicious"
	data, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"type":"exec"`) {
		t.Fatalf("type not serialised as name: %s", data)
	}
	var back Event
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if back.Type != TypeExec || back.Comm != "nginx" || back.Filename != "/bin/sh" || back.Label != "malicious" {
		t.Fatalf("round trip mismatch: %+v", back)
	}
	// numeric type is still accepted for older traces
	var numeric Event
	if err := json.Unmarshal([]byte(`{"type":5,"pid":7}`), &numeric); err != nil {
		t.Fatal(err)
	}
	if numeric.Type != TypeNetConnect || numeric.PID != 7 {
		t.Fatalf("numeric type: %+v", numeric)
	}
}

func TestSummaryAndCapName(t *testing.T) {
	ev := Event{Type: TypeNetConnect, Addr: "198.51.100.23", Port: 4444}
	if got := ev.Summary(); got != "connect 198.51.100.23:4444" {
		t.Fatalf("Summary = %q", got)
	}
	if got := CapName(21); got != "CAP_SYS_ADMIN" {
		t.Fatalf("CapName(21) = %q", got)
	}
	if got := CapName(99); got != "CAP_99" {
		t.Fatalf("CapName(99) = %q", got)
	}
}
