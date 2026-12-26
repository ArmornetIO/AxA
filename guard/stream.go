package guard

import (
	"context"
	"strings"
)

// StreamChecker checks a streamed answer a line at a time: text is held
// until its line is complete, the line runs the output guards, and only then
// is it handed back for delivery. A refusal leaves earlier lines delivered
// and ends the stream; nothing after it is ever returned.
type StreamChecker struct {
	c       *Call
	ctx     context.Context
	pending strings.Builder
	prior   strings.Builder
	err     error
}

// Stream starts checking a streamed answer. ctx is the call's: the guards
// run under it for as long as the stream lasts.
func (c *Call) Stream(ctx context.Context) *StreamChecker { return &StreamChecker{c: c, ctx: ctx} }

// Write takes the next piece of the answer and returns the lines it
// completed, checked. On an error the lines before it are still returned
// and must be the last thing delivered.
func (s *StreamChecker) Write(delta string) (lines []string, err error) {
	if s.err != nil {
		return nil, s.err
	}
	s.pending.WriteString(delta)
	for {
		rest := s.pending.String()
		i := strings.IndexByte(rest, '\n')
		if i < 0 {
			return lines, nil
		}
		s.pending.Reset()
		s.pending.WriteString(rest[i+1:])
		out, err := s.check(rest[:i+1], true)
		if err != nil {
			return lines, err
		}
		if out != "" {
			lines = append(lines, out)
		}
	}
}

// Flush checks the text held so far as a line of its own and returns it, for
// when the answer's text is interrupted before its line ends: a tool call
// follows, or the text block closes.
func (s *StreamChecker) Flush() (string, error) {
	if s.err != nil {
		return "", s.err
	}
	held := s.pending.String()
	if held == "" {
		return "", nil
	}
	s.pending.Reset()
	return s.check(held, true)
}

// Close checks what is left once the answer has ended, and with it the
// guards that judge the whole answer. It returns the text still to deliver.
func (s *StreamChecker) Close() (tail string, err error) {
	if s.err != nil {
		return "", s.err
	}
	return s.check(s.pending.String(), false)
}

// Text is the answer as the model wrote it, up to the last checked line.
func (s *StreamChecker) Text() string { return s.prior.String() }

func (s *StreamChecker) check(text string, partial bool) (string, error) {
	a, err := s.c.outs.Run(s.ctx, Answer{Req: s.c.req, Text: text, Prior: s.prior.String(), Partial: partial})
	if err != nil {
		s.err = s.c.g.fail(s.ctx, s.c.facts.Model, err)
		return "", s.err
	}
	s.prior.WriteString(text)
	return a.Text, nil
}
