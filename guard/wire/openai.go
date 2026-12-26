package wire

import (
	"context"
	"errors"
	"strings"

	"github.com/ArmornetIO/axa/guard"
)

type openai struct{}

func (openai) Name() string { return "openai" }

func (openai) Error(status int, message string) []byte {
	kind := "invalid_request_error"
	if status >= 500 {
		kind = "server_error"
	}
	return errorBody(openaiError{Error: openaiErrorDetail{Message: message, Type: kind}})
}

func (openai) Decode(raw []byte) (*Body, error) {
	doc, err := decode(raw)
	if err != nil {
		return nil, err
	}
	// The stream reader follows one answer. Several at once would interleave.
	if n, ok := integer(doc["n"]); ok && n > 1 {
		return nil, errors.New("wire: more than one choice per request is not supported")
	}
	b := &Body{raw: raw, doc: doc}
	b.Stream, _ = doc["stream"].(bool)
	b.Model = str(doc, "model")
	for _, key := range []string{"max_completion_tokens", "max_tokens"} {
		if n, ok := integer(doc[key]); ok {
			b.maxTokens = n
			b.setMax = func(n int) { doc[key] = n }
			break
		}
	}
	format, _ := doc["response_format"].(map[string]any)
	b.wantJSON = strings.HasPrefix(str(format, "type"), "json_")

	msgs, ok := doc["messages"].([]any)
	if !ok {
		return nil, errors.New("wire: messages is not a list")
	}
	b.addSystem = func(s string) {
		doc["messages"] = append([]any{chatMessage{Role: "system", Content: s}}, msgs...)
	}
	for i, m := range msgs {
		msg, ok := m.(map[string]any)
		if !ok {
			return nil, errors.New("wire: a message is not an object")
		}
		role := str(msg, "role")
		untrusted := untrustedOpenAI(role)
		if role == "developer" {
			// The newer name for the system role; the guards extend either.
			role = "system"
		}
		switch content := msg["content"].(type) {
		case nil:
			// An assistant turn that only called tools.
		case string:
			b.add(role, content, untrusted, i, func(s string) { msg["content"] = s })
		case []any:
			for _, item := range content {
				part, _ := item.(map[string]any)
				if s, ok := part["text"].(string); ok && str(part, "type") == "text" {
					b.add(role, s, untrusted, i, func(s string) { part["text"] = s })
				}
			}
		default:
			return nil, errors.New("wire: a message's content is neither text nor a list of parts")
		}
	}
	return b, nil
}

// Answer checks the text and the tool calls of a whole response.
func (openai) Answer(ctx context.Context, raw []byte, c *guard.Call) ([]byte, error) {
	doc, err := decode(raw)
	if err != nil {
		return nil, err
	}
	choices, _ := doc["choices"].([]any)
	changed := false
	for _, item := range choices {
		choice, _ := item.(map[string]any)
		msg, _ := choice["message"].(map[string]any)
		calls, _ := msg["tool_calls"].([]any)
		for _, tc := range calls {
			call, _ := tc.(map[string]any)
			fn, _ := call["function"].(map[string]any)
			if err := c.CheckData(ctx, str(fn, "arguments")); err != nil {
				return nil, err
			}
		}
		answer, ok := msg["content"].(string)
		if !ok {
			continue
		}
		checked, err := c.CheckAnswer(ctx, answer)
		if err != nil {
			return nil, err
		}
		if checked != answer {
			msg["content"] = checked
			changed = true
		}
	}
	if !changed {
		return raw, nil
	}
	return encode(doc)
}

// openaiError is the Chat Completions API's error body; param and code are
// always present, null when they don't apply.
type openaiError struct {
	Error openaiErrorDetail `json:"error"`
}

type openaiErrorDetail struct {
	Message string  `json:"message"`
	Type    string  `json:"type"`
	Param   *string `json:"param"`
	Code    *string `json:"code"`
}

// chatMessage is a Chat Completions message with text content.
type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}
