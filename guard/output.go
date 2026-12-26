package guard

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/ArmornetIO/axa/guard/screen"
)

// canary refuses an answer that repeats this call's canary: the system
// prompt is leaking (LLM07).
func canary(_ context.Context, c *Call, a Answer) (Answer, error) {
	if c.canary != "" && strings.Contains(a.Text, c.canary) {
		return a, refuse("canary", "system-prompt-leak", screen.SevCritical, "the answer repeats the system prompt's marker")
	}
	return a, nil
}

// jsonShape refuses an answer with no JSON object when the request asked for
// JSON (LLM05): the caller would otherwise act on whatever text came back.
// When streaming, it judges the whole answer at its last line.
func jsonShape(_ context.Context, _ *Call, a Answer) (Answer, error) {
	if !a.Req.WantJSON || a.Partial {
		return a, nil
	}
	whole := a.Prior + a.Text
	start, end := strings.Index(whole, "{"), strings.LastIndex(whole, "}")
	if start < 0 || end <= start || !json.Valid([]byte(whole[start:end+1])) {
		return a, refuse("json", "not-json", screen.SevMedium, "the answer has no JSON object")
	}
	return a, nil
}

// screenAnswer screens every answer (LLM02, LLM05): credentials and
// invisible-character attacks refuse it; zero-width characters are removed.
func screenAnswer(_ context.Context, _ *Call, a Answer) (Answer, error) {
	safe, err := screen.New(a.Text, screen.GuardOutput())
	var se *screen.ScreenError
	if errors.As(err, &se) {
		return a, &Refusal{Guard: "screen", Findings: se.Findings}
	}
	if err != nil {
		return a, err
	}
	a.Text = safe.String()
	return a, nil
}
