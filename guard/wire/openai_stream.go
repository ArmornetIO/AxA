package wire

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"strings"

	"github.com/ArmornetIO/axa/guard"
)

// Stream passes a chat completions stream through the checks. Text is held
// until its line is complete and has passed. Tool calls arrive as fragments
// of JSON, so their chunks are held until the answer finishes.
func (openai) Stream(ctx context.Context, src io.Reader, dst io.Writer, c *guard.Call) error {
	in := events{r: bufio.NewReader(src)}
	out := &sink{w: dst}
	sc := c.Stream(ctx)

	var (
		last  map[string]any // the latest chunk, for its id, model and time
		calls [][]byte
		args  strings.Builder
		done  bool // the whole-answer checks have run
	)
	// chunk is a chunk of this stream carrying only the given text, and the
	// finish reason when there is one. It keeps the upstream chunk's own
	// identifying fields, whatever their values, so it stays a map.
	chunk := func(content string, finish *string) map[string]any {
		out := make(map[string]any, 7)
		out["object"] = "chat.completion.chunk"
		for _, k := range []string{"id", "object", "created", "model", "system_fingerprint", "service_tier"} {
			if v, ok := last[k]; ok {
				out[k] = v
			}
		}
		out["choices"] = []chunkChoice{{Delta: textDelta{Content: content}, FinishReason: finish}}
		return out
	}
	// blocked ends the answer the way the API ends one its own filter stops:
	// a last chunk with that finish reason, then the end marker. The status
	// stays 200; the client keeps what it has.
	blocked := func(cause error) error {
		filtered := "content_filter"
		out.json("", chunk("", &filtered))
		out.raw([]byte("data: [DONE]"))
		return errors.Join(cause, out.err)
	}
	fail := func(err error) error {
		if !refused(err) {
			return err
		}
		return blocked(err)
	}

	for {
		ev, err := in.next()
		if err == io.EOF {
			return out.err
		}
		if err != nil {
			return err
		}
		m := object(ev.data)
		choices, _ := m["choices"].([]any)
		if m == nil || len(choices) == 0 {
			// The end marker, a usage chunk, a comment: nothing to check.
			if bytes.Equal(bytes.TrimSpace(ev.data), []byte("[DONE]")) && !done {
				// A stream that ended without saying why.
				if _, err := sc.Close(); err != nil {
					return fail(err)
				}
			}
			out.raw(ev.raw)
			continue
		}
		last = m
		choice, _ := choices[0].(map[string]any)
		delta, _ := choice["delta"].(map[string]any)

		if tc, _ := delta["tool_calls"].([]any); len(tc) > 0 {
			for _, item := range tc {
				call, _ := item.(map[string]any)
				fn, _ := call["function"].(map[string]any)
				args.WriteString(str(fn, "arguments"))
			}
			calls = append(calls, ev.raw)
			continue
		}
		if s, _ := delta["content"].(string); s != "" {
			lines, err := sc.Write(s)
			for _, line := range lines {
				out.json("", chunk(line, nil))
			}
			if err != nil {
				return fail(err)
			}
			if choice["finish_reason"] == nil {
				continue
			}
		}
		if choice["finish_reason"] != nil {
			// The answer is complete: its last line has no newline to finish
			// it, and the held tool calls can be judged whole.
			rest, err := sc.Flush()
			if err != nil {
				return fail(err)
			}
			if rest != "" {
				out.json("", chunk(rest, nil))
			}
			if args.Len() > 0 {
				if err := c.CheckData(ctx, args.String()); err != nil {
					return fail(err)
				}
			}
			for _, raw := range calls {
				out.raw(raw)
			}
			calls = nil
			if _, err := sc.Close(); err != nil {
				return fail(err)
			}
			done = true
			// The finish chunk goes on without the text it may have carried,
			// which was sent above once checked.
			delete(delta, "content")
			out.json("", m)
			continue
		}
		out.raw(ev.raw)
		if out.err != nil {
			return out.err
		}
	}
}

// chunkChoice is the one choice of a chunk the guard writes itself.
type chunkChoice struct {
	Index        int       `json:"index"`
	Delta        textDelta `json:"delta"`
	FinishReason *string   `json:"finish_reason"`
}

// textDelta is a chunk's delta: text, or nothing on the last chunk.
type textDelta struct {
	Content string `json:"content,omitempty"`
}
