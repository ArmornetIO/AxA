package wire

import (
	"context"
	"errors"
	"strings"

	"github.com/ArmornetIO/axa/guard"
)

type anthropic struct{}

func (anthropic) Name() string { return "anthropic" }

func (anthropic) Error(status int, message string) []byte {
	kind := "invalid_request_error"
	if status >= 500 {
		kind = "api_error"
	}
	return errorBody(anthropicError{Type: "error", Error: anthropicErrorDetail{Type: kind, Message: message}})
}

func (anthropic) Decode(raw []byte) (*Body, error) {
	doc, err := decode(raw)
	if err != nil {
		return nil, err
	}
	b := &Body{raw: raw, doc: doc}
	b.Stream, _ = doc["stream"].(bool)
	b.Model = str(doc, "model")
	if n, ok := integer(doc["max_tokens"]); ok {
		b.maxTokens = n
		b.setMax = func(n int) { doc["max_tokens"] = n }
	}
	if cfg, _ := doc["output_config"].(map[string]any); cfg != nil {
		format, _ := cfg["format"].(map[string]any)
		b.wantJSON = str(format, "type") == "json_schema"
	}

	switch sys := doc["system"].(type) {
	case nil:
		b.addSystem = func(s string) { doc["system"] = s }
	case string:
		b.add("system", sys, false, -1, func(s string) { doc["system"] = s })
	case []any:
		b.blocks("system", sys, false, -1)
		// A system prompt of blocks with no text block to extend.
		b.addSystem = func(s string) { doc["system"] = append(sys, textBlock{Type: "text", Text: s}) }
	default:
		return nil, errors.New("wire: system is neither text nor a list of blocks")
	}

	msgs, ok := doc["messages"].([]any)
	if !ok {
		return nil, errors.New("wire: messages is not a list")
	}
	for i, m := range msgs {
		msg, ok := m.(map[string]any)
		if !ok {
			return nil, errors.New("wire: a message is not an object")
		}
		role := str(msg, "role")
		switch content := msg["content"].(type) {
		case string:
			b.add(role, content, false, i, func(s string) { msg["content"] = s })
		case []any:
			b.blocks(role, content, false, i)
		default:
			return nil, errors.New("wire: a message's content is neither text nor a list of blocks")
		}
	}
	return b, nil
}

// blocks collects the text of a list of content blocks. untrusted is
// inherited: text inside a tool result stays untrusted however deep it sits.
func (b *Body) blocks(role string, list []any, untrusted bool, message int) {
	for _, item := range list {
		block, ok := item.(map[string]any)
		if !ok {
			continue
		}
		kind := str(block, "type")
		outside := untrusted || untrustedAnthropic(kind)
		if role == "assistant" && strings.HasSuffix(kind, "_tool_result") {
			// The result of a tool the provider ran, inside the turn the model
			// wrote around it. The model has already read it, and the provider
			// expects the turn back as it sent it.
			continue
		}
		switch kind {
		case "text":
			if s, ok := block["text"].(string); ok {
				b.add(role, s, outside, message, func(s string) { block["text"] = s })
			}
		case "thinking", "redacted_thinking", "tool_use", "server_tool_use", "image":
			// The model's own reasoning and calls go back exactly as it wrote
			// them; an image has no text.
		case "document":
			source, _ := block["source"].(map[string]any)
			switch data := source["data"].(type) {
			case string:
				// Only a plain-text source is text; base64 is a file.
				if str(source, "type") == "text" {
					b.add(role, data, true, message, func(s string) { source["data"] = s })
				}
			}
			switch inner := source["content"].(type) {
			case string:
				b.add(role, inner, true, message, func(s string) { source["content"] = s })
			case []any:
				b.blocks(role, inner, true, message)
			}
		default:
			b.nested(role, block, outside, message)
		}
	}
}

// nested collects the text of a block this package has no case for, by the
// shapes every result block shares: a content field holding text or blocks,
// and the output of a command.
func (b *Body) nested(role string, block map[string]any, untrusted bool, message int) {
	for _, key := range []string{"stdout", "stderr"} {
		if s, ok := block[key].(string); ok && s != "" {
			b.add(role, s, untrusted, message, func(s string) { block[key] = s })
		}
	}
	switch inner := block["content"].(type) {
	case string:
		b.add(role, inner, untrusted, message, func(s string) { block["content"] = s })
	case []any:
		b.blocks(role, inner, untrusted, message)
	case map[string]any:
		b.blocks(role, []any{inner}, untrusted, message)
	}
}

// Answer checks the text and the tool calls of a whole response.
func (anthropic) Answer(ctx context.Context, raw []byte, c *guard.Call) ([]byte, error) {
	doc, err := decode(raw)
	if err != nil {
		return nil, err
	}
	content, _ := doc["content"].([]any)
	var texts []map[string]any
	var whole strings.Builder
	for _, item := range content {
		block, _ := item.(map[string]any)
		switch str(block, "type") {
		case "text":
			texts = append(texts, block)
			whole.WriteString(str(block, "text"))
		case "tool_use", "server_tool_use":
			args, err := encode(block["input"])
			if err != nil {
				return nil, err
			}
			if err := c.CheckData(ctx, string(args)); err != nil {
				return nil, err
			}
		}
	}
	checked, err := c.CheckAnswer(ctx, whole.String())
	if err != nil {
		return nil, err
	}
	if checked == whole.String() {
		return raw, nil
	}
	rewrite(texts, "text", checked)
	return encode(doc)
}

// rewrite puts an answer the guards changed back into its blocks. The checks
// read the answer as one text, so the changed text goes in the first block
// and the others are emptied: nothing a guard removed can survive in a later
// block.
func rewrite(blocks []map[string]any, key, checked string) {
	for i, block := range blocks {
		if i == 0 {
			block[key] = checked
		} else {
			block[key] = ""
		}
	}
}

// anthropicError is the Messages API's error body.
type anthropicError struct {
	Type  string               `json:"type"`
	Error anthropicErrorDetail `json:"error"`
}

type anthropicErrorDetail struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

// textBlock is a Messages API text content block.
type textBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}
