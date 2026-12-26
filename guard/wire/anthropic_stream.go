package wire

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strings"

	"github.com/ArmornetIO/axa/guard"
)

// Stream passes a Messages stream through the checks. Every event goes on as
// it arrived except two kinds: text deltas, which are held until their line
// is complete and has passed, and tool calls, whose arguments arrive as
// fragments of JSON and are held until the block closes.
func (anthropic) Stream(ctx context.Context, src io.Reader, dst io.Writer, c *guard.Call) error {
	in := events{r: bufio.NewReader(src)}
	out := &sink{w: dst}
	sc := c.Stream(ctx)

	type held struct {
		events [][]byte
		args   strings.Builder
	}
	text := map[string]bool{}   // open text blocks, by index
	tools := map[string]*held{} // open tool calls, by index

	// blocked ends the message the way the API ends one it refuses itself:
	// the open block closes, the message stops with the refusal reason, and
	// nothing follows. The status stays 200; the client keeps what it has.
	blocked := func(open any, cause error) error {
		if open != nil {
			out.json("content_block_stop", blockStop{Type: "content_block_stop", Index: open})
		}
		out.json("message_delta", messageDelta{Type: "message_delta", Delta: stopDelta{StopReason: "refusal"}})
		out.json("message_stop", messageStop{Type: "message_stop"})
		return errors.Join(cause, out.err)
	}
	delta := func(index any, s string) {
		out.json("content_block_delta", blockDelta{Type: "content_block_delta", Index: index, Delta: textBlock{Type: "text_delta", Text: s}})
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
		index := m["index"]
		key, _ := index.(interface{ String() string })
		id := ""
		if key != nil {
			id = key.String()
		}
		switch str(m, "type") {
		case "content_block_start":
			block, _ := m["content_block"].(map[string]any)
			switch str(block, "type") {
			case "text":
				text[id] = true
			case "tool_use", "server_tool_use":
				tools[id] = &held{events: [][]byte{ev.raw}}
				continue
			}
		case "content_block_delta":
			d, _ := m["delta"].(map[string]any)
			if h := tools[id]; h != nil {
				h.events = append(h.events, ev.raw)
				h.args.WriteString(str(d, "partial_json"))
				continue
			}
			if str(d, "type") == "text_delta" {
				lines, err := sc.Write(str(d, "text"))
				for _, line := range lines {
					delta(index, line)
				}
				if err != nil {
					if !refused(err) {
						return err
					}
					return blocked(index, err)
				}
				continue
			}
		case "content_block_stop":
			if h := tools[id]; h != nil {
				delete(tools, id)
				if err := c.CheckData(ctx, h.args.String()); err != nil {
					if !refused(err) {
						return err
					}
					// Nothing of this block was sent, so there is none to close.
					return blocked(nil, err)
				}
				for _, raw := range h.events {
					out.raw(raw)
				}
			}
			if text[id] {
				delete(text, id)
				// The block's last line has no newline to complete it.
				rest, err := sc.Flush()
				if err != nil {
					if !refused(err) {
						return err
					}
					return blocked(index, err)
				}
				if rest != "" {
					delta(index, rest)
				}
			}
		case "message_delta":
			// The answer is complete: the guards that judge all of it run now.
			if _, err := sc.Close(); err != nil {
				if !refused(err) {
					return err
				}
				return blocked(nil, err)
			}
		}
		out.raw(ev.raw)
		if out.err != nil {
			return out.err
		}
	}
}

// The stream events the guard writes itself. Index is the block's index as
// the upstream sent it, passed back unchanged.
type blockStop struct {
	Type  string `json:"type"`
	Index any    `json:"index"`
}

type blockDelta struct {
	Type  string    `json:"type"`
	Index any       `json:"index"`
	Delta textBlock `json:"delta"`
}

type messageDelta struct {
	Type  string    `json:"type"`
	Delta stopDelta `json:"delta"`
	Usage usage     `json:"usage"`
}

type stopDelta struct {
	StopReason   string  `json:"stop_reason"`
	StopSequence *string `json:"stop_sequence"`
}

type usage struct {
	OutputTokens int `json:"output_tokens"`
}

type messageStop struct {
	Type string `json:"type"`
}
