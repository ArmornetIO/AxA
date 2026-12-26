// Package wire reads the two model APIs agents speak, the Anthropic Messages
// API and OpenAI chat completions, into the text parts the guards check, and
// writes checked text back. A body is decoded as generic JSON and only the
// text a guard changed is replaced, so a field this package has never heard
// of reaches the provider as the client sent it.
package wire

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/ArmornetIO/axa/guard"
)

// Reader is one API's request, answer and stream format.
type Reader interface {
	// Name is the provider kind, for guard.Facts.ProviderKind.
	Name() string
	// Decode reads a request body. A body it cannot read is an error: the
	// caller must refuse it, never forward it unchecked.
	Decode(body []byte) (*Body, error)
	// Answer checks a whole, non-streamed response body and returns the body
	// to deliver.
	Answer(ctx context.Context, body []byte, c *guard.Call) ([]byte, error)
	// Stream copies a streamed answer from src to dst, holding text until
	// its line has passed the checks. When a check refuses, it ends the
	// stream the way the provider itself ends a refused answer, and returns
	// the refusal.
	Stream(ctx context.Context, src io.Reader, dst io.Writer, c *guard.Call) error
	// Error is a response body in the provider's own error shape.
	Error(status int, message string) []byte
}

// readers is keyed by the API's path, with any host prefix already removed.
var readers = map[string]Reader{
	"/v1/messages":         anthropic{},
	"/v1/chat/completions": openai{},
}

// For is the reader for an API path.
func For(path string) (Reader, bool) {
	r, ok := readers[path]
	return r, ok
}

// text is one place in a decoded body that holds text.
type text struct {
	part guard.Part
	// message is the index of the message the text belongs to, or -1 for
	// text outside the message list.
	message int
	set     func(string)
}

// Body is a decoded request.
type Body struct {
	raw   []byte
	doc   map[string]any
	texts []text
	// Stream is true when the client asked for a streamed answer.
	Stream bool
	// Model is the model the client named.
	Model string

	maxTokens int
	wantJSON  bool
	setMax    func(int)
	addSystem func(string)
}

func (b *Body) add(role, s string, untrusted bool, message int, set func(string)) {
	b.texts = append(b.texts, text{part: guard.Part{Role: role, Text: s, Untrusted: untrusted}, message: message, set: set})
}

// Request is the body as the guards read it.
func (b *Body) Request() guard.Request {
	r := guard.Request{Parts: make([]guard.Part, len(b.texts)), MaxTokens: b.maxTokens, WantJSON: b.wantJSON}
	for i, t := range b.texts {
		r.Parts[i] = t.part
	}
	return r
}

// MarkUntrusted marks every text of the listed messages untrusted. It only
// ever adds marks: text the structure already marks stays marked.
func (b *Body) MarkUntrusted(messages []int) {
	for i := range b.texts {
		for _, m := range messages {
			if b.texts[i].message == m {
				b.texts[i].part.Untrusted = true
			}
		}
	}
}

// Conversation identifies the conversation a request continues, from the
// text it opens with: the system prompt and the first message. A client that
// resends its history sends the same opening every time.
func (b *Body) Conversation() string {
	h := sha256.New()
	for _, t := range b.texts {
		if t.message > 0 {
			break
		}
		_, _ = io.WriteString(h, t.part.Role)
		h.Write([]byte{0})
		_, _ = io.WriteString(h, t.part.Text)
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Apply writes a checked request back and returns the body to forward. The
// client's own bytes are returned when the guards changed nothing.
func (b *Body) Apply(checked guard.Request) ([]byte, error) {
	added := len(checked.Parts) - len(b.texts)
	if added < 0 || added > 1 {
		return nil, fmt.Errorf("wire: %d parts came back for %d", len(checked.Parts), len(b.texts))
	}
	changed := false
	if added == 1 {
		// The guards add one thing: a system prompt, when there was none.
		b.addSystem(checked.Parts[0].Text)
		changed = true
	}
	for i, t := range b.texts {
		if got := checked.Parts[i+added].Text; got != t.part.Text {
			t.set(got)
			changed = true
		}
	}
	if checked.MaxTokens != b.maxTokens && b.setMax != nil {
		b.setMax(checked.MaxTokens)
		changed = true
	}
	if !changed {
		return b.raw, nil
	}
	return encode(b.doc)
}

// decode reads JSON keeping numbers as written, so a body that is re-encoded
// carries the same digits.
func decode(body []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return nil, errors.New("wire: the body is not a JSON object")
	}
	if dec.More() {
		return nil, errors.New("wire: the body has data after its JSON object")
	}
	return doc, nil
}

func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// integer reads a JSON number that must be a whole number.
func integer(v any) (int, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	return int(i), err == nil
}

// str reads m[key] as a string, "" when it is absent or something else.
func str(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

// errorBody is the shared part of both providers' error shapes.
func errorBody(v any) []byte {
	b, _ := encode(v)
	return b
}

// ParseUntrusted reads the Armornet-Untrusted header: message indexes,
// counted from 0, separated by commas.
func ParseUntrusted(header string) ([]int, error) {
	var out []int
	for _, f := range strings.Split(header, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		n, ok := integer(json.Number(f))
		if !ok || n < 0 {
			return nil, fmt.Errorf("wire: %q is not a message index", f)
		}
		out = append(out, n)
	}
	return out, nil
}
