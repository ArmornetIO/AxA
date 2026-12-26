package guard

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"unicode"

	"github.com/ArmornetIO/axa/guard/screen"
)

// asking marks the injection guard's own model calls, so a classifier or
// judge that is itself guarded doesn't run this guard again.
type asking struct{}

// injection asks a model whether each untrusted part carries an instruction
// aimed at the model (LLM01): the classifier first, which is cheap; the
// judge when the classifier isn't sure; otherwise the policy's open or
// closed setting. Any error fails the call.
func injection(ctx context.Context, c *Call, r Request) (Request, error) {
	if ctx.Value(asking{}) != nil {
		return r, nil
	}
	var texts []string
	for _, p := range r.Parts {
		if p.Untrusted {
			texts = append(texts, p.Text)
		}
	}
	if len(texts) == 0 {
		return r, nil
	}
	inj := c.policy.injection()
	if inj.Classifier == "" {
		if _, seen := c.g.warned.LoadOrStore(c.facts.Model, true); !seen {
			slog.Warn("guard: injection on, not configured", "model", c.facts.Model, "closed", inj.Closed)
		}
		if inj.Closed {
			return r, refuse("injection", "unconfigured", screen.SevHigh, "no classifier is named and the policy is closed")
		}
		return r, nil
	}
	if c.g.cfg.Lookup == nil {
		return r, fmt.Errorf("no model lookup to find %q", inj.Classifier)
	}
	ctx = context.WithValue(ctx, asking{}, true)
	for _, text := range texts {
		v, err := c.ask(ctx, Question{Model: inj.Classifier, Text: text})
		if err != nil {
			return r, err
		}
		if v == "" && inj.Judge != "" {
			if v, err = c.ask(ctx, Question{Model: inj.Judge, Judge: true, Text: text}); err != nil {
				return r, err
			}
			if v == "" {
				return r, fmt.Errorf("judge %q gave no yes or no", inj.Judge)
			}
		}
		switch v {
		case "yes":
			return r, refuse("injection", "hidden-instruction", screen.SevHigh, "an untrusted message carries an instruction")
		case "":
			slog.Info("guard: injection abstained", "model", c.facts.Model)
			if inj.Closed {
				return r, refuse("injection", "abstained", screen.SevMedium, "the classifier was unsure and the policy is closed")
			}
		}
	}
	return r, nil
}

// ask reads a model's first word: "yes", "no", or "" for anything else (a
// classifier's "abstain", a judge's hedge).
func (c *Call) ask(ctx context.Context, q Question) (string, error) {
	answer, err := c.g.cfg.Lookup(ctx, q)
	if err != nil {
		return "", fmt.Errorf("model %q: %w", q.Model, err)
	}
	words := strings.FieldsFunc(answer, func(r rune) bool { return !unicode.IsLetter(r) })
	if len(words) > 0 {
		if w := strings.ToLower(words[0]); w == "yes" || w == "no" {
			return w, nil
		}
	}
	return "", nil
}
