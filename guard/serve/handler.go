// Package serve is the guard as an HTTP handler: a client points its
// Anthropic or OpenAI base URL at it, and every request and answer passes the
// checks on its way to and from the real API. The host owns the listener.
package serve

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ArmornetIO/axa/guard"
	"github.com/ArmornetIO/axa/guard/wire"
)

// Headers a client may send to the handler. Neither is forwarded.
const (
	// HeaderUntrusted lists message indexes, counted from 0, to treat as
	// untrusted on top of what the request's structure already marks.
	HeaderUntrusted = "Armornet-Untrusted"
	// HeaderBuffered asks, with the value 1, for the answer to be held until
	// all of it has passed.
	HeaderBuffered = "Armornet-Buffered"
)

const (
	// maxBody is the most the handler reads of a request or a whole answer.
	// It sits above the APIs' own 32 MB request limit, so it only stops a
	// body no provider would take; the budget guard sets the real limit on
	// text.
	maxBody = 64 << 20
	// A held answer may be this large and take this long; past either it is
	// refused, so holding answers can't exhaust the host.
	maxHeld  = 8 << 20
	holdTime = 300 * time.Second
)

func (h *handler) holdTime() time.Duration {
	if h.cfg.HoldTime > 0 {
		return h.cfg.HoldTime
	}
	return holdTime
}

// Config is what the handler needs from its host.
type Config struct {
	Guard *guard.Guard
	// Anthropic and OpenAI are where requests under /anthropic and /openai
	// go. Nil is the vendor's own API.
	Anthropic, OpenAI *url.URL
	// Buffered holds every streamed answer until all of it has passed.
	Buffered bool
	// Client makes the upstream calls; nil is a client with no timeout, so a
	// long stream is never cut.
	Client *http.Client
	// HoldTime is how long a buffered answer may take; zero is 300 s.
	HoldTime time.Duration
}

// api is one guarded prefix.
type api struct {
	upstream *url.URL
	// chat is the endpoint whose requests and answers are both checked.
	chat string
	// requestOnly endpoints carry the same request body but answer with
	// something that is not model text.
	requestOnly []string
}

type handler struct {
	cfg  Config
	apis map[string]api
}

// New returns the handler. Paths: /anthropic/v1/messages,
// /openai/v1/chat/completions and /healthz.
func New(cfg Config) (http.Handler, error) {
	if cfg.Guard == nil {
		return nil, errors.New("serve: a guard is required")
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{}
	}
	h := &handler{cfg: cfg, apis: map[string]api{}}
	for _, v := range []struct {
		name, fallback string
		a              api
	}{
		{"anthropic", "https://api.anthropic.com", api{upstream: cfg.Anthropic, chat: "/v1/messages", requestOnly: []string{"/v1/messages/count_tokens"}}},
		{"openai", "https://api.openai.com", api{upstream: cfg.OpenAI, chat: "/v1/chat/completions"}},
	} {
		a := v.a
		if a.upstream == nil {
			a.upstream, _ = url.Parse(v.fallback)
		}
		if a.upstream.Scheme == "" || a.upstream.Host == "" {
			return nil, fmt.Errorf("serve: the %s upstream needs a scheme and a host", v.name)
		}
		h.apis[v.name] = a
	}
	return h, nil
}

// health is the /healthz answer: the guards a caller's traffic passes through.
type health struct {
	Status string   `json:"status"`
	Guards []string `json:"guards"`
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(health{Status: "ok", Guards: h.cfg.Guard.Active()})
		return
	}
	prefix, path, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	path = "/" + path
	a, ok := h.apis[prefix]
	if !ok {
		http.NotFound(w, r)
		return
	}
	reader, _ := wire.For(a.chat)
	switch {
	case r.Method == http.MethodPost && path == a.chat:
		h.chat(w, r, a, path, reader, true)
	case r.Method == http.MethodPost && contains(a.requestOnly, path):
		h.chat(w, r, a, path, reader, false)
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		// A read with no body carries nothing to check and returns no model
		// text: the model list, a file's metadata.
		resp, err := h.forward(r, a, path, nil)
		if err != nil {
			refuse(w, reader, http.StatusBadGateway, "the upstream API could not be reached")
			return
		}
		defer resp.Body.Close()
		relay(w, resp, resp.Body)
	default:
		// Anything else could carry text past the checks, so it is not sent.
		refuse(w, reader, http.StatusBadRequest, "this endpoint is not supported through the guard: "+r.Method+" "+path)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// chat checks a request, forwards it, and checks the answer when answer is
// true.
func (h *handler) chat(w http.ResponseWriter, r *http.Request, a api, path string, reader wire.Reader, answer bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		refuse(w, reader, http.StatusBadRequest, "the request body could not be read or is too large")
		return
	}
	body, err := reader.Decode(raw)
	if err != nil {
		refuse(w, reader, http.StatusBadRequest, "the request body is not one the guard can read for "+a.chat)
		return
	}
	marks, err := wire.ParseUntrusted(r.Header.Get(HeaderUntrusted))
	if err != nil {
		refuse(w, reader, http.StatusBadRequest, "the "+HeaderUntrusted+" header is not a list of message indexes")
		return
	}
	body.MarkUntrusted(marks)

	ctx := r.Context()
	facts := guard.Facts{Model: body.Model, ProviderKind: reader.Name(), Conversation: body.Conversation()}
	checked, call, err := h.cfg.Guard.CheckRequest(ctx, facts, body.Request())
	if err != nil {
		h.fail(w, reader, err)
		return
	}
	out, err := body.Apply(checked)
	if err != nil {
		h.fail(w, reader, err)
		return
	}
	resp, err := h.forward(r, a, path, out)
	if err != nil {
		slog.WarnContext(ctx, "guard: upstream unreachable", "api", reader.Name(), "err", err)
		refuse(w, reader, http.StatusBadGateway, "the upstream API could not be reached")
		return
	}
	defer resp.Body.Close()

	// The provider's own errors, and answers that are not model text, pass
	// as they are.
	if !answer || resp.StatusCode < 200 || resp.StatusCode > 299 {
		relay(w, resp, resp.Body)
		return
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		h.stream(w, r, resp, reader, call)
		return
	}
	whole, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil || len(whole) > maxBody {
		refuse(w, reader, http.StatusBadGateway, "the upstream answer could not be read")
		return
	}
	checkedAnswer, err := reader.Answer(ctx, whole, call)
	if err != nil {
		h.fail(w, reader, err)
		return
	}
	relay(w, resp, bytes.NewReader(checkedAnswer))
}

// stream delivers a streamed answer: line by line as each passes, or, when
// buffered, all at once after the last has.
func (h *handler) stream(w http.ResponseWriter, r *http.Request, resp *http.Response, reader wire.Reader, call *guard.Call) {
	ctx := r.Context()
	if !h.cfg.Buffered && r.Header.Get(HeaderBuffered) != "1" {
		copyHeader(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		err := reader.Stream(ctx, resp.Body, flusher{w, http.NewResponseController(w)}, call)
		var refusal *guard.Refusal
		if err != nil && !errors.As(err, &refusal) && ctx.Err() == nil {
			// The status is sent and the stream is half out: all that is left
			// is to stop. The client sees a stream with no end.
			slog.WarnContext(ctx, "guard: stream ended early", "api", reader.Name(), "err", err)
		}
		return
	}
	// Closing the body is what stops a read that has waited too long.
	var late atomic.Bool
	timer := time.AfterFunc(h.holdTime(), func() {
		late.Store(true)
		_ = resp.Body.Close()
	})
	defer timer.Stop()
	held := &capped{max: maxHeld}
	if err := reader.Stream(ctx, resp.Body, held, call); err != nil {
		if errors.Is(err, errTooLarge) || late.Load() {
			refuse(w, reader, http.StatusBadRequest, "the answer is too large or too slow to hold until it is checked")
			return
		}
		h.fail(w, reader, err)
		return
	}
	relay(w, resp, &held.buf)
}

// fail answers a check that did not pass: a refusal is the caller's problem
// and says nothing of why; a broken check is ours.
func (h *handler) fail(w http.ResponseWriter, reader wire.Reader, err error) {
	var refusal *guard.Refusal
	if errors.As(err, &refusal) {
		refuse(w, reader, http.StatusBadRequest, refusal.Error())
		return
	}
	slog.Warn("guard: a check failed", "api", reader.Name(), "err", err)
	refuse(w, reader, http.StatusBadGateway, "a safety check could not be completed")
}

func refuse(w http.ResponseWriter, reader wire.Reader, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(reader.Error(status, message)) // #nosec G705 -- a JSON document the reader encodes, served as application/json
}

// notForwarded are headers that describe one connection or one body, and
// the handler's own. Everything else, the caller's credentials included,
// goes on untouched and unlogged.
var notForwarded = map[string]bool{
	"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true, "Proxy-Authorization": true,
	"Proxy-Connection": true, "Te": true, "Trailer": true, "Transfer-Encoding": true, "Upgrade": true,
	"Content-Length": true, "Host": true,
	// Left out so the transport asks for, and undoes, compression itself:
	// the checks read the answer as text.
	"Accept-Encoding": true, "Content-Encoding": true,
	HeaderUntrusted: true, HeaderBuffered: true,
}

func copyHeader(dst, src http.Header) {
	for k, vs := range src {
		if notForwarded[http.CanonicalHeaderKey(k)] {
			continue
		}
		dst[k] = append([]string(nil), vs...)
	}
}

func (h *handler) forward(r *http.Request, a api, path string, body []byte) (*http.Response, error) {
	u := *a.upstream
	u.Path = strings.TrimSuffix(u.Path, "/") + path
	u.RawQuery = r.URL.RawQuery
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, u.String(), rd)
	if err != nil {
		return nil, err
	}
	copyHeader(req.Header, r.Header)
	// #nosec G704 -- the host is the configured upstream; only the path and query come from the caller, as in any reverse proxy
	return h.cfg.Client.Do(req)
}

// relay writes an upstream response with the given body.
func relay(w http.ResponseWriter, resp *http.Response, body io.Reader) {
	copyHeader(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, body)
}

// flusher lets the stream reader push each event out as it is written.
type flusher struct {
	io.Writer
	rc *http.ResponseController
}

func (f flusher) Flush() { _ = f.rc.Flush() }

var errTooLarge = errors.New("serve: the held answer is too large")

// capped holds a stream up to a size.
type capped struct {
	buf bytes.Buffer
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	if c.buf.Len()+len(p) > c.max {
		return 0, errTooLarge
	}
	return c.buf.Write(p)
}
