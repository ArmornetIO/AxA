// Package guard checks a model call on the way in and the way out. It knows
// nothing about transports or providers: a host turns its request into Parts,
// calls CheckRequest, sends what comes back, and passes the answer through the
// Call it was given. Every guard is on unless policy says otherwise, and a
// guard that fails fails the call (OWASP LLM01/02/05/07/10).
//
// A guard is a stage in one direction. How it decides is its own business: a
// rule (a pattern, a size), a prompt (fencing untrusted text, a canary), or
// another model (a classifier, a judge).
package guard

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/ArmornetIO/axa/guard/chain"
	"github.com/ArmornetIO/axa/guard/screen"
)

// Part is one piece of request text, in the order the model reads it.
type Part struct {
	Role string
	Text string
	// Untrusted marks text written by people or code the caller does not
	// work for: a tool result, a fetched page, a file.
	Untrusted bool
}

// Request is the text of one model call and the two settings guards read.
type Request struct {
	Parts []Part
	// MaxTokens is the answer limit the caller asked for; 0 is none.
	MaxTokens int
	// WantJSON is true when the caller asked for a JSON answer.
	WantJSON bool
}

// Facts is what a host knows about the call that the text doesn't say.
type Facts struct {
	// Model names the model for the host's refusal records.
	Model string
	// ProviderKind is the kind of provider the request leaves for, matched
	// against Policy.SecretsProviders.
	ProviderKind string
	// Classifier is true for a model that only classifies its input. Fencing
	// that input or extending its system prompt would change what it was
	// trained on, so the prompt guards skip it.
	Classifier bool
	// Conversation identifies the conversation this call belongs to, when the
	// host resends the whole history on every call. Calls that share it get
	// the same canary and the same notices, so the guards' additions stay a
	// stable prefix: the provider's prompt cache keeps working, and a
	// provider that rejects edited history sees none. Empty is a call on its
	// own, with a fresh canary.
	Conversation string
}

// Answer is model text on its way to the caller. When streaming, Text is one
// completed line, Prior is what was already delivered, and Partial is true
// for every line but the last.
type Answer struct {
	Req     Request // after the input guards: carries the notices
	Text    string
	Prior   string
	Partial bool
}

// Refusal is a guard's decision that a call must not go ahead. Its message
// is the same whatever refused, so a prober learns nothing from it; which
// guard and why are for the host's records.
type Refusal struct {
	Guard    string
	Findings []screen.Finding
}

func (*Refusal) Error() string { return "blocked by a safety check" }

func refuse(guard, class string, sev screen.Severity, detail string) *Refusal {
	return &Refusal{Guard: guard, Findings: []screen.Finding{{Rule: guard, Class: class, Start: -1, End: -1, Severity: sev, Detail: detail}}}
}

// Report is one refusal, for the host's records: never the text.
type Report struct {
	Model    string
	Guard    string
	Class    string
	Severity string
}

// Question is one text the injection guard asks a model about.
type Question struct {
	Model string
	// Judge is false for the classifier, which is sent the text alone, and
	// true for the judge, which the host prompts to answer yes or no.
	Judge bool
	Text  string
}

// Lookup asks a model and returns its answer. The host owns the model and
// how it is prompted; ctx must reach any guarded call the host makes, so the
// question isn't itself checked for injection.
type Lookup func(ctx context.Context, q Question) (answer string, err error)

// Extra is a host's own output check, run after the named guard. Policy
// switches it on and off by Name like any other guard.
type Extra struct {
	After  string
	Name   string
	Output func(ctx context.Context, a Answer) (Answer, error)
}

// Config is a host's seams. The zero value runs every guard and logs refusals.
type Config struct {
	// Policy is read once per call, so a change applies on the next call. A
	// nil func or a nil result is every guard on.
	Policy func() *Policy
	// Report is told of each refusal, in its own goroutine.
	Report func(context.Context, Report)
	// Lookup serves the guards that ask a model.
	Lookup Lookup
	Extra  []Extra
}

// Guard runs the checks for one host.
type Guard struct {
	cfg    Config
	order  []string
	extras map[string]Extra
	// warned holds the models already logged as having the injection guard
	// on with no classifier.
	warned sync.Map
	// key derives a conversation's canary; it never leaves the process.
	key [32]byte
}

// New checks the host's extras and returns its guard.
func New(cfg Config) (*Guard, error) {
	g := &Guard{cfg: cfg, order: slices.Clone(all), extras: map[string]Extra{}}
	if _, err := rand.Read(g.key[:]); err != nil {
		return nil, err
	}
	for _, e := range cfg.Extra {
		at := slices.Index(g.order, e.After)
		switch {
		case e.Name == "" || e.Output == nil:
			return nil, errors.New("guard: an extra check needs a name and an output func")
		case slices.Contains(g.order, e.Name):
			return nil, fmt.Errorf("guard: extra check %q is already a guard", e.Name)
		case at < 0:
			return nil, fmt.Errorf("guard: extra check %q runs after unknown guard %q", e.Name, e.After)
		}
		g.order = slices.Insert(g.order, at+1, e.Name)
		g.extras[e.Name] = e
	}
	return g, nil
}

// Names is every guard this host runs, its extras included, in run order.
func (g *Guard) Names() []string { return slices.Clone(g.order) }

// Active is the guards the policy in force now leaves on, in run order.
func (g *Guard) Active() []string {
	var p *Policy
	if g.cfg.Policy != nil {
		p = g.cfg.Policy()
	}
	var on []string
	for _, n := range g.order {
		if p.On(n) {
			on = append(on, n)
		}
	}
	return on
}

// Call is one checked request, and the only way to check its answer.
type Call struct {
	g      *Guard
	facts  Facts
	policy *Policy
	canary string // set by hardening, checked by canary
	req    Request
	outs   chain.Stage[Answer]
}

// On reports whether the named guard ran for this call.
func (c *Call) On(name string) bool { return c.policy.On(name) }

// CheckRequest runs the input guards. It returns the request to send, which
// may differ from r, and the Call that checks the answer. An error is a
// *Refusal or a guard's failure; either way the call must not go ahead.
func (g *Guard) CheckRequest(ctx context.Context, f Facts, r Request) (Request, *Call, error) {
	c := &Call{g: g, facts: f}
	if g.cfg.Policy != nil {
		c.policy = g.cfg.Policy()
	}
	var ins []chain.Stage[Request]
	var outs []chain.Stage[Answer]
	for _, n := range g.order {
		if !c.policy.On(n) {
			continue
		}
		if fn, ok := inputs[n]; ok {
			ins = append(ins, chain.Func[Request]{ID: n, Fn: func(ctx context.Context, r Request) (Request, error) { return fn(ctx, c, r) }})
		}
		if fn, ok := outputs[n]; ok {
			outs = append(outs, chain.Func[Answer]{ID: n, Fn: func(ctx context.Context, a Answer) (Answer, error) { return fn(ctx, c, a) }})
		}
		if e, ok := g.extras[n]; ok {
			outs = append(outs, chain.Func[Answer]{ID: n, Fn: e.Output})
		}
	}
	checked, err := chain.Serial(ins...).Run(ctx, r)
	if err != nil {
		return r, nil, g.fail(ctx, f.Model, err)
	}
	c.req, c.outs = checked, chain.Serial(outs...)
	return checked, c, nil
}

// CheckAnswer runs the output guards on a whole answer and returns the text
// to deliver.
func (c *Call) CheckAnswer(ctx context.Context, text string) (string, error) {
	a, err := c.outs.Run(ctx, Answer{Req: c.req, Text: text})
	if err != nil {
		return "", c.g.fail(ctx, c.facts.Model, err)
	}
	return a.Text, nil
}

// CheckData checks text that is part of the answer but is not prose: the
// arguments of a tool call. The guards that judge the whole answer skip it,
// and it is never rewritten, only passed or refused.
func (c *Call) CheckData(ctx context.Context, text string) error {
	if _, err := c.outs.Run(ctx, Answer{Req: c.req, Text: text, Partial: true}); err != nil {
		return c.g.fail(ctx, c.facts.Model, err)
	}
	return nil
}

// newCanary is this call's marker: random, or derived from the conversation
// so every call in it carries the same one.
func (c *Call) newCanary() (string, error) {
	var b [16]byte
	if c.facts.Conversation == "" {
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
	} else {
		mac := hmac.New(sha256.New, c.g.key[:])
		mac.Write([]byte(c.facts.Conversation))
		copy(b[:], mac.Sum(nil))
	}
	return "canary-" + hex.EncodeToString(b[:]), nil
}

// reportTimeout bounds one refusal report, which outlives its call.
const reportTimeout = 10 * time.Second

// fail turns a chain error into what the caller gets: the bare Refusal, so
// the guard's name stays out of the message, or the guard's failure.
func (g *Guard) fail(ctx context.Context, model string, err error) error {
	var r *Refusal
	if errors.As(err, &r) {
		rep := Report{Model: model, Guard: r.Guard, Severity: screen.SevHigh.String()}
		if len(r.Findings) > 0 {
			rep.Class, rep.Severity = r.Findings[0].Class, r.Findings[0].Severity.String()
		}
		// The one log line per refusal: no text.
		slog.Warn("guard: refused", "model", rep.Model, "guard", rep.Guard, "class", rep.Class, "severity", rep.Severity)
		if g.cfg.Report != nil {
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), reportTimeout)
			go func() {
				defer cancel()
				g.cfg.Report(rctx, rep)
			}()
		}
		return r
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return fmt.Errorf("guard %w", err)
}
