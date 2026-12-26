package wire

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/ArmornetIO/axa/guard"
)

// event is one server-sent event: the lines between two blank lines.
type event struct {
	raw  []byte // as received, without the blank line that ends it
	name string // the "event:" field
	data []byte // the "data:" field; several data lines are joined by "\n"
}

// events reads a stream one event at a time.
type events struct{ r *bufio.Reader }

func (e *events) next() (event, error) {
	var ev event
	var data [][]byte
	for {
		line, err := e.r.ReadBytes('\n')
		trimmed := bytes.TrimRight(line, "\r\n")
		if len(trimmed) > 0 {
			ev.raw = append(ev.raw, trimmed...)
			ev.raw = append(ev.raw, '\n')
			switch {
			case bytes.HasPrefix(trimmed, []byte("event:")):
				ev.name = string(bytes.TrimSpace(trimmed[len("event:"):]))
			case bytes.HasPrefix(trimmed, []byte("data:")):
				data = append(data, bytes.TrimPrefix(trimmed[len("data:"):], []byte(" ")))
			}
		}
		done := len(trimmed) == 0 && len(ev.raw) > 0
		if err != nil && len(ev.raw) > 0 {
			done = true // a last event with no blank line after it
		}
		if done {
			ev.data = bytes.Join(data, []byte("\n"))
			return ev, nil
		}
		if err != nil {
			return ev, err
		}
	}
}

// sink writes events to the client and flushes each one, so a checked line
// is on the wire as soon as it has passed.
type sink struct {
	w   io.Writer
	err error
}

func (s *sink) raw(b []byte) {
	if s.err != nil {
		return
	}
	if _, s.err = s.w.Write(append(bytes.TrimRight(b, "\n"), '\n', '\n')); s.err != nil {
		return
	}
	if f, ok := s.w.(interface{ Flush() }); ok {
		f.Flush()
	}
}

// json writes an event whose data is v. name is empty for an API whose
// events are data lines only.
func (s *sink) json(name string, v any) {
	data, err := encode(v)
	if err != nil {
		s.err = errors.Join(s.err, err)
		return
	}
	var b []byte
	if name != "" {
		b = append(append(b, "event: "...), name...)
		b = append(b, '\n')
	}
	s.raw(append(append(b, "data: "...), data...))
}

// object decodes an event's data, or returns nil when it is not a JSON object.
func object(data []byte) map[string]any {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var m map[string]any
	if dec.Decode(&m) != nil {
		return nil
	}
	return m
}

// refused reports whether err is a guard's refusal, as opposed to a broken
// guard or a broken connection.
func refused(err error) bool {
	var r *guard.Refusal
	return errors.As(err, &r)
}
