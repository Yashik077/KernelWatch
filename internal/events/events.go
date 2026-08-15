// Package events defines the KernelWatch event model and the decoder for
// the raw samples produced by the eBPF programs (see ebpf/kernelwatch.h).
package events

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Type identifies the kind of event. The numeric values match the
// KW_EVENT_* defines in ebpf/kernelwatch.h.
type Type uint32

const (
	TypeUnknown Type = 0
	TypeExec    Type = 1
)

const (
	HeaderSize = 28
	ExecSize   = 364 // header + comm[16] + filename[128] + argv[192]
)

var ErrShortSample = errors.New("events: sample shorter than event layout")

// Event is the user-space representation of one kernel event.
type Event struct {
	Type     Type   `json:"type"`
	TsNs     int64  `json:"ts_ns"`
	PID      uint32 `json:"pid"`
	PPID     uint32 `json:"ppid"`
	UID      uint32 `json:"uid"`
	Ret      int32  `json:"ret,omitempty"`
	Comm     string `json:"comm,omitempty"`
	Filename string `json:"filename,omitempty"`
	Argv     string `json:"argv,omitempty"`
}

// Decode turns one raw ring buffer sample into an Event.
func Decode(raw []byte) (Event, error) {
	if len(raw) < HeaderSize {
		return Event{}, fmt.Errorf("%w: got %d bytes", ErrShortSample, len(raw))
	}
	le := binary.LittleEndian
	ev := Event{
		Type: Type(le.Uint32(raw[0:4])),
		PID:  le.Uint32(raw[4:8]),
		PPID: le.Uint32(raw[8:12]),
		UID:  le.Uint32(raw[12:16]),
		TsNs: int64(le.Uint64(raw[16:24])),
		Ret:  int32(le.Uint32(raw[24:28])),
	}
	switch ev.Type {
	case TypeExec:
		if len(raw) < ExecSize {
			return Event{}, fmt.Errorf("%w: exec needs %d, got %d", ErrShortSample, ExecSize, len(raw))
		}
		ev.Comm = cString(raw[28:44])
		ev.Filename = cString(raw[44:172])
		ev.Argv = cString(raw[172:364])
	default:
		return Event{}, fmt.Errorf("events: unknown type %d", uint32(ev.Type))
	}
	return ev, nil
}

func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}
