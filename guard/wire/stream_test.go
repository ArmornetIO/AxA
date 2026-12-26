package wire

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"
)

// anthropicSSE builds a Messages stream from text pieces for block 0, an
// optional tool call as block 1, and the usual closing events.
func anthropicSSE(pieces []string, toolArgs []string) string {
	var b strings.Builder
	ev := func(name, data string) { fmt.Fprintf(&b, "event: %s\ndata: %s\n\n", name, data) }
	ev("message_start", `{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","content":[],"usage":{"input_tokens":3,"output_tokens":0}}}`)
	ev("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`)
	ev("ping", `{"type":"ping"}`)
	for _, p := range pieces {
		ev("content_block_delta", fmt.Sprintf(`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":%q}}`, p))
	}
	ev("content_block_stop", `{"type":"content_block_stop","index":0}`)
	if toolArgs != nil {
		ev("content_block_start", `{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"t1","name":"send","input":{}}}`)
		for _, a := range toolArgs {
			ev("content_block_delta", fmt.Sprintf(`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":%q}}`, a))
		}
		ev("content_block_stop", `{"type":"content_block_stop","index":1}`)
	}
	ev("message_delta", `{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":9}}`)
	ev("message_stop", `{"type":"message_stop"}`)
	return b.String()
}

// result is what an unmodified client would hold after reading a stream.
type result struct {
	text, args, stop string
}

// readAnthropic follows a Messages stream the way the vendor's clients do,
// and fails on anything they would reject: a delta or stop for a block that
// is not open, a block left open at the end, or no message_stop.
func readAnthropic(t *testing.T, stream []byte) result {
	t.Helper()
	var r result
	open := map[string]bool{}
	started, stopped := false, false
	in := events{r: bufio.NewReader(bytes.NewReader(stream))}
	for {
		ev, err := in.next()
		if err == io.EOF {
			break
		}
		m := object(ev.data)
		if m == nil || str(m, "type") != ev.name {
			t.Fatalf("event %q carries %s", ev.name, ev.data)
		}
		if stopped {
			t.Fatalf("event %q after message_stop", ev.name)
		}
		id := fmt.Sprint(m["index"])
		switch ev.name {
		case "message_start":
			started = true
		case "content_block_start":
			open[id] = true
		case "content_block_delta":
			if !open[id] {
				t.Fatalf("delta for block %s, which is not open", id)
			}
			d := m["delta"].(map[string]any)
			r.text += str(d, "text")
			r.args += str(d, "partial_json")
		case "content_block_stop":
			if !open[id] {
				t.Fatalf("stop for block %s, which is not open", id)
			}
			delete(open, id)
		case "message_delta":
			if len(open) > 0 {
				t.Fatalf("message_delta with blocks still open: %v", open)
			}
			r.stop = str(m["delta"].(map[string]any), "stop_reason")
			if _, ok := m["usage"].(map[string]any)["output_tokens"]; !ok {
				t.Fatal("message_delta without usage.output_tokens")
			}
		case "message_stop":
			stopped = true
		}
	}
	if !started || !stopped {
		t.Fatalf("started %v, stopped %v", started, stopped)
	}
	return r
}

func TestAnthropicStream(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pieces  []string
		args    []string
		json    bool
		want    result
		refused bool
	}{
		{name: "clean", pieces: []string{"first li", "ne\nsecond", " line"}, want: result{text: "first line\nsecond line", stop: "end_turn"}},
		{name: "clean with a tool call", pieces: []string{"calling\n"}, args: []string{`{"to":`, `"bob"}`}, want: result{text: "calling\n", args: `{"to":"bob"}`, stop: "end_turn"}},
		{name: "refused on line 3", pieces: []string{"one\ntwo\nkey AKIA", "IOSFODNN7EXAMPLE\nnever\n"}, want: result{text: "one\ntwo\n", stop: "refusal"}, refused: true},
		{name: "refused in the last line", pieces: []string{"one\n", leak}, want: result{text: "one\n", stop: "refusal"}, refused: true},
		{name: "refused tool arguments", pieces: []string{"sending\n"}, args: []string{`{"body":"AKIAIOSF`, `ODNN7EXAMPLE"}`}, want: result{text: "sending\n", stop: "refusal"}, refused: true},
		{name: "refused whole answer", pieces: []string{"not json\n"}, json: true, want: result{text: "not json\n", stop: "refusal"}, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := For("/v1/messages")
			upstream := anthropicSSE(tc.pieces, tc.args)
			var out bytes.Buffer
			err := r.Stream(ctx, strings.NewReader(upstream), &out, call(t, tc.json))
			if isRefusal(err) != tc.refused {
				t.Fatalf("err %v", err)
			}
			if got := readAnthropic(t, out.Bytes()); got != tc.want {
				t.Errorf("client holds %+v, want %+v\n%s", got, tc.want, out.String())
			}
			if !tc.refused {
				// Nothing is dropped or reordered: every upstream event that
				// is not a text delta is in the output, in order.
				rest := out.String()
				for _, ev := range strings.Split(upstream, "\n\n") {
					if ev == "" || strings.Contains(ev, "text_delta") {
						continue
					}
					i := strings.Index(rest, ev)
					if i < 0 {
						t.Fatalf("lost or reordered:\n%s", ev)
					}
					rest = rest[i+len(ev):]
				}
			}
		})
	}
}

// openaiSSE builds a chat completions stream.
func openaiSSE(pieces []string, toolArgs []string) string {
	var b strings.Builder
	chunk := func(delta, finish string) {
		fmt.Fprintf(&b, "data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"created\":17,\"model\":\"gpt-x\",\"choices\":[{\"index\":0,\"delta\":%s,\"finish_reason\":%s}]}\n\n", delta, finish)
	}
	chunk(`{"role":"assistant","content":""}`, "null")
	for _, p := range pieces {
		chunk(fmt.Sprintf(`{"content":%q}`, p), "null")
	}
	finish := `"stop"`
	for i, a := range toolArgs {
		if i == 0 {
			chunk(fmt.Sprintf(`{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"send","arguments":%q}}]}`, a), "null")
		} else {
			chunk(fmt.Sprintf(`{"tool_calls":[{"index":0,"function":{"arguments":%q}}]}`, a), "null")
		}
		finish = `"tool_calls"`
	}
	chunk(`{}`, finish)
	b.WriteString("data: {\"id\":\"c1\",\"object\":\"chat.completion.chunk\",\"created\":17,\"model\":\"gpt-x\",\"choices\":[],\"usage\":{\"total_tokens\":5}}\n\n")
	b.WriteString("data: [DONE]\n\n")
	return b.String()
}

// readOpenAI follows a chat completions stream the way the vendor's clients
// do: every data line is a chunk with the stream's id, until [DONE].
func readOpenAI(t *testing.T, stream []byte) result {
	t.Helper()
	var r result
	done := false
	in := events{r: bufio.NewReader(bytes.NewReader(stream))}
	for {
		ev, err := in.next()
		if err == io.EOF {
			break
		}
		if done {
			t.Fatalf("data after [DONE]: %s", ev.data)
		}
		if string(ev.data) == "[DONE]" {
			done = true
			continue
		}
		m := object(ev.data)
		if m == nil || str(m, "id") != "c1" || str(m, "object") != "chat.completion.chunk" {
			t.Fatalf("not a chunk of this stream: %s", ev.data)
		}
		for _, c := range m["choices"].([]any) {
			choice := c.(map[string]any)
			if r.stop != "" {
				t.Fatalf("a choice after the finish reason: %s", ev.data)
			}
			delta := choice["delta"].(map[string]any)
			r.text += str(delta, "content")
			calls, _ := delta["tool_calls"].([]any)
			for _, tc := range calls {
				r.args += str(tc.(map[string]any)["function"].(map[string]any), "arguments")
			}
			r.stop = str(choice, "finish_reason")
		}
	}
	if !done {
		t.Fatal("no [DONE]")
	}
	return r
}

func TestOpenAIStream(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pieces  []string
		args    []string
		json    bool
		want    result
		refused bool
	}{
		{name: "clean", pieces: []string{"first li", "ne\nsecond", " line"}, want: result{text: "first line\nsecond line", stop: "stop"}},
		{name: "clean with a tool call", pieces: []string{"calling\n"}, args: []string{`{"to":`, `"bob"}`}, want: result{text: "calling\n", args: `{"to":"bob"}`, stop: "tool_calls"}},
		{name: "refused on line 3", pieces: []string{"one\ntwo\nkey AKIA", "IOSFODNN7EXAMPLE\nnever\n"}, want: result{text: "one\ntwo\n", stop: "content_filter"}, refused: true},
		{name: "refused in the last line", pieces: []string{"one\n", leak}, want: result{text: "one\n", stop: "content_filter"}, refused: true},
		{name: "refused tool arguments", pieces: []string{"sending\n"}, args: []string{`{"body":"AKIAIOSF`, `ODNN7EXAMPLE"}`}, want: result{text: "sending\n", stop: "content_filter"}, refused: true},
		{name: "refused whole answer", pieces: []string{"not json\n"}, json: true, want: result{text: "not json\n", stop: "content_filter"}, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := For("/v1/chat/completions")
			var out bytes.Buffer
			err := r.Stream(ctx, strings.NewReader(openaiSSE(tc.pieces, tc.args)), &out, call(t, tc.json))
			if isRefusal(err) != tc.refused {
				t.Fatalf("err %v", err)
			}
			if got := readOpenAI(t, out.Bytes()); got != tc.want {
				t.Errorf("client holds %+v, want %+v\n%s", got, tc.want, out.String())
			}
			if !tc.refused && !strings.Contains(out.String(), `"usage":{"total_tokens":5}`) {
				t.Error("the usage chunk was lost")
			}
		})
	}
}

// flushCounter counts flushes: each checked line must reach the client when
// it passes, not when the answer ends.
type flushCounter struct {
	bytes.Buffer
	n int
}

func (f *flushCounter) Flush() { f.n++ }

func TestStreamFlushesEachEvent(t *testing.T) {
	r, _ := For("/v1/messages")
	var out flushCounter
	if err := r.Stream(ctx, strings.NewReader(anthropicSSE([]string{"a\n", "b\n"}, nil)), &out, call(t, false)); err != nil {
		t.Fatal(err)
	}
	if want := strings.Count(out.String(), "\n\n"); out.n != want {
		t.Errorf("%d flushes for %d events", out.n, want)
	}
}
