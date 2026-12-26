package wire

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/ArmornetIO/axa/guard"
)

var ctx = context.Background()

const anthropicRequest = `{
  "model": "claude-opus-5-5", "max_tokens": 1024, "stream": true,
  "future_field": {"kept": [1, 2.50, 1e3]},
  "system": [{"type": "text", "text": "You review code.", "cache_control": {"type": "ephemeral"}}],
  "messages": [
    {"role": "user", "content": "read the file"},
    {"role": "assistant", "content": [
      {"type": "thinking", "thinking": "hm", "signature": "sig"},
      {"type": "text", "text": "Reading."},
      {"type": "tool_use", "id": "t1", "name": "read", "input": {"path": "a.txt"}},
      {"type": "web_fetch_tool_result", "tool_use_id": "s1", "content": {"type": "web_fetch_result", "content": {"type": "document", "source": {"type": "text", "data": "fetched"}}}}
    ]},
    {"role": "user", "content": [
      {"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "file body"}, {"type": "image", "source": {"type": "base64", "data": "AAAA"}}]},
      {"type": "tool_result", "tool_use_id": "t2", "content": "plain result"},
      {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": "doc text"}},
      {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": "JVBERi0="}},
      {"type": "search_result", "source": "https://x", "title": "t", "content": [{"type": "text", "text": "found"}]},
      {"type": "text", "text": "what does it say?"}
    ]}
  ]
}`

const openaiRequest = `{
  "model": "gpt-x", "max_completion_tokens": 900, "response_format": {"type": "json_object"},
  "future_field": true,
  "messages": [
    {"role": "developer", "content": "You review code."},
    {"role": "user", "content": [{"type": "text", "text": "read it"}, {"type": "image_url", "image_url": {"url": "data:x"}}]},
    {"role": "assistant", "content": null, "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "read", "arguments": "{}"}}]},
    {"role": "tool", "tool_call_id": "c1", "content": "file body"}
  ]
}`

type seen struct {
	role, text string
	untrusted  bool
}

func parts(b *Body) []seen {
	var out []seen
	for _, p := range b.Request().Parts {
		out = append(out, seen{p.Role, p.Text, p.Untrusted})
	}
	return out
}

// TestTrustFromStructure: where text sits decides its trust, for every kind
// of block, and the model's own turn goes back untouched.
func TestTrustFromStructure(t *testing.T) {
	r, _ := For("/v1/messages")
	b, err := r.Decode([]byte(anthropicRequest))
	if err != nil {
		t.Fatal(err)
	}
	want := []seen{
		{"system", "You review code.", false},
		{"user", "read the file", false},
		{"assistant", "Reading.", false},
		{"user", "file body", true},
		{"user", "plain result", true},
		{"user", "doc text", true},
		{"user", "found", true},
		{"user", "what does it say?", false},
	}
	if got := parts(b); !reflect.DeepEqual(got, want) {
		t.Errorf("anthropic parts:\n got %+v\nwant %+v", got, want)
	}
	if !b.Stream || b.Request().MaxTokens != 1024 {
		t.Errorf("stream %v, max tokens %d", b.Stream, b.Request().MaxTokens)
	}

	r, _ = For("/v1/chat/completions")
	b, err = r.Decode([]byte(openaiRequest))
	if err != nil {
		t.Fatal(err)
	}
	want = []seen{
		{"system", "You review code.", false},
		{"user", "read it", false},
		{"tool", "file body", true},
	}
	if got := parts(b); !reflect.DeepEqual(got, want) {
		t.Errorf("openai parts:\n got %+v\nwant %+v", got, want)
	}
	if req := b.Request(); req.MaxTokens != 900 || !req.WantJSON {
		t.Errorf("openai settings %+v", req)
	}
}

// TestHeaderOnlyAddsMarks (FR-008): the caller can mark a message untrusted
// and can never clear a mark the structure set.
func TestHeaderOnlyAddsMarks(t *testing.T) {
	r, _ := For("/v1/messages")
	b, _ := r.Decode([]byte(anthropicRequest))
	idx, err := ParseUntrusted(" 0, 0 ,")
	if err != nil || !reflect.DeepEqual(idx, []int{0, 0}) {
		t.Fatalf("parsed %v, %v", idx, err)
	}
	b.MarkUntrusted(idx)
	got := parts(b)
	if !got[1].untrusted {
		t.Error("message 0 must now be untrusted")
	}
	if !got[3].untrusted || got[7].untrusted || got[0].untrusted {
		t.Errorf("marks elsewhere must be as the structure set them: %+v", got)
	}
	for _, bad := range []string{"-1", "x", "1.5", "0;1"} {
		if _, err := ParseUntrusted(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

func same(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y any
	if err := json.Unmarshal(a, &x); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &y); err != nil {
		t.Fatal(err)
	}
	return reflect.DeepEqual(x, y)
}

// TestApplyChangesOnlyText (FR-006): a rewrite differs from what the client
// sent in the changed text and nothing else.
func TestApplyChangesOnlyText(t *testing.T) {
	for path, raw := range map[string]string{"/v1/messages": anthropicRequest, "/v1/chat/completions": openaiRequest} {
		r, _ := For(path)
		b, err := r.Decode([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		req := b.Request()
		if out, err := b.Apply(req); err != nil || !bytes.Equal(out, []byte(raw)) {
			t.Errorf("%s: an unchanged request must be the client's own bytes (%v)", path, err)
		}
		for i := range req.Parts {
			req.Parts[i].Text = "<" + req.Parts[i].Text + ">"
		}
		req.MaxTokens = 77
		out, err := b.Apply(req)
		if err != nil {
			t.Fatal(err)
		}
		// Undo the rewrite in the output: what is left must be the input.
		back, _ := r.Decode(out)
		undo := back.Request()
		for i := range undo.Parts {
			undo.Parts[i].Text = strings.TrimSuffix(strings.TrimPrefix(undo.Parts[i].Text, "<"), ">")
		}
		undo.MaxTokens = b.maxTokens
		restored, err := back.Apply(undo)
		if err != nil || !same(t, restored, []byte(raw)) {
			t.Errorf("%s: more than the text changed:\n%s", path, out)
		}
		if !bytes.Contains(out, []byte("2.50")) && path == "/v1/messages" {
			t.Errorf("numbers must keep their digits: %s", out)
		}
	}
}

// TestApplyAddsASystemPrompt: the guards add one thing, a system prompt.
func TestApplyAddsASystemPrompt(t *testing.T) {
	for path, raw := range map[string]string{
		"/v1/messages":         `{"max_tokens":5,"messages":[{"role":"user","content":"hi"}]}`,
		"/v1/chat/completions": `{"messages":[{"role":"user","content":"hi"}]}`,
	} {
		r, _ := For(path)
		b, _ := r.Decode([]byte(raw))
		req := b.Request()
		req.Parts = append([]guard.Part{{Role: "system", Text: "notice"}}, req.Parts...)
		out, err := b.Apply(req)
		if err != nil {
			t.Fatal(err)
		}
		again, err := r.Decode(out)
		if err != nil {
			t.Fatal(err)
		}
		if got := parts(again); len(got) != 2 || got[0] != (seen{"system", "notice", false}) || got[1].text != "hi" {
			t.Errorf("%s: %s", path, out)
		}
	}
}

func TestUndecodableIsAnError(t *testing.T) {
	for path, bodies := range map[string][]string{
		"/v1/messages":         {``, `[]`, `{"messages":"x"}`, `{"messages":[1]}`, `{"messages":[{"role":"user","content":5}]}`, `{"system":5,"messages":[]}`, `{"messages":[]} trailing`},
		"/v1/chat/completions": {`nope`, `{"messages":{}}`, `{"n":2,"messages":[]}`, `{"messages":[{"role":"user","content":5}]}`},
	} {
		r, _ := For(path)
		for _, body := range bodies {
			if _, err := r.Decode([]byte(body)); err == nil {
				t.Errorf("%s: %q must not decode", path, body)
			}
		}
	}
	if _, ok := For("/v1/responses"); ok {
		t.Error("an endpoint with no reader has none")
	}
}

func TestConversationIsItsOpening(t *testing.T) {
	r, _ := For("/v1/messages")
	turn1, _ := r.Decode([]byte(`{"system":"s","messages":[{"role":"user","content":"hi"}]}`))
	turn2, _ := r.Decode([]byte(`{"system":"s","messages":[{"role":"user","content":"hi"},{"role":"assistant","content":"yo"},{"role":"user","content":"more"}]}`))
	other, _ := r.Decode([]byte(`{"system":"s","messages":[{"role":"user","content":"hello"}]}`))
	if turn1.Conversation() != turn2.Conversation() || turn1.Conversation() == other.Conversation() {
		t.Error("a conversation is named by its system prompt and first message")
	}
}

func call(t *testing.T, wantJSON bool) *guard.Call {
	t.Helper()
	g, err := guard.New(guard.Config{})
	if err != nil {
		t.Fatal(err)
	}
	_, c, err := g.CheckRequest(ctx, guard.Facts{}, guard.Request{Parts: []guard.Part{{Role: "user", Text: "hi"}}, WantJSON: wantJSON})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func isRefusal(err error) bool {
	var r *guard.Refusal
	return errors.As(err, &r)
}

const leak = "AKIAIOSFODNN7EXAMPLE"

func TestAnswer(t *testing.T) {
	for _, tc := range []struct {
		name, path, body string
		refused          bool
		contains         string
	}{
		{name: "anthropic clean", path: "/v1/messages", body: `{"content":[{"type":"text","text":"fine"}],"stop_reason":"end_turn"}`},
		{name: "anthropic secret", path: "/v1/messages", body: `{"content":[{"type":"text","text":"key ` + leak + `"}]}`, refused: true},
		{name: "anthropic secret across blocks", path: "/v1/messages", body: `{"content":[{"type":"text","text":"key AKIAIOSF"},{"type":"text","text":"ODNN7EXAMPLE"}]}`, refused: true},
		{name: "anthropic secret in tool input", path: "/v1/messages", body: `{"content":[{"type":"tool_use","id":"t","name":"send","input":{"body":"` + leak + `"}}]}`, refused: true},
		{name: "anthropic zero-width stripped", path: "/v1/messages", body: `{"content":[{"type":"text","text":"ok​ay"}],"id":"m"}`, contains: `"okay"`},
		{name: "openai clean", path: "/v1/chat/completions", body: `{"choices":[{"message":{"role":"assistant","content":"fine"}}]}`},
		{name: "openai secret", path: "/v1/chat/completions", body: `{"choices":[{"message":{"role":"assistant","content":"key ` + leak + `"}}]}`, refused: true},
		{name: "openai secret in tool arguments", path: "/v1/chat/completions", body: `{"choices":[{"message":{"content":null,"tool_calls":[{"function":{"name":"send","arguments":"{\"k\":\"` + leak + `\"}"}}]}}]}`, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := For(tc.path)
			out, err := r.Answer(ctx, []byte(tc.body), call(t, false))
			if isRefusal(err) != tc.refused {
				t.Fatalf("err %v", err)
			}
			switch {
			case tc.refused && out != nil:
				t.Error("a refused answer returns no body")
			case tc.contains != "" && !bytes.Contains(out, []byte(tc.contains)):
				t.Errorf("got %s", out)
			case !tc.refused && tc.contains == "" && !bytes.Equal(out, []byte(tc.body)):
				t.Error("an unchanged answer must be the provider's own bytes")
			}
		})
	}
}

func TestErrorShapes(t *testing.T) {
	a, _ := For("/v1/messages")
	if got := string(a.Error(400, "blocked")); got != `{"type":"error","error":{"type":"invalid_request_error","message":"blocked"}}` {
		t.Error(got)
	}
	o, _ := For("/v1/chat/completions")
	if got := string(o.Error(502, "broken")); got != `{"error":{"message":"broken","type":"server_error","param":null,"code":null}}` {
		t.Error(got)
	}
}
