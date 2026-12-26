package dex

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go.opentelemetry.io/otel/trace"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ArmornetIO/axa/authn"
	"github.com/ArmornetIO/axa/internal/dex/server/signer"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
)

// WorkloadAttempt is one token exchange by an agent presenting its org IdP's
// token. Config.Workload sees every attempt, failed ones included,
// so the host can audit each.
type WorkloadAttempt struct {
	ConnectorID string
	ClientID    string
	// Subject, Audience and Expiry are the verified upstream claims; they are
	// zero when Err is set.
	Subject  string
	Audience []string
	Expiry   time.Time
	// Groups is the upstream token's groups claim, verified with the rest. It
	// is the org's own wording, so it reaches a token only through
	// Config.WorkloadGroups.
	Groups []string
	// Email is the upstream token's email claim, set only when the IdP marks
	// it verified. Some directories know a workload by it, not by Subject.
	Email string
	// Err is set when the upstream token did not verify; the host still
	// records the attempt and must refuse it.
	Err error
}

// agentTokenClaims is the claim set of the fork's newClientCredentialsToken:
// the agent token has two writers, and AgentTokenProvider reads both. Aud is a
// string because Dex marshals a one-element audience that way.
type agentTokenClaims struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	Audience string `json:"aud"`
	Expiry   int64  `json:"exp"`
	IssuedAt int64  `json:"iat"`
	// Groups is absent from a client_credentials token: only an exchange has
	// an upstream to take them from.
	Groups []string `json:"groups,omitempty"`
}

// mintAgentToken signs clientID's agent token, expiring at now+ttl or
// notAfter, whichever is first, so it never outlives the token it was
// exchanged for.
func mintAgentToken(ctx context.Context, s signer.Signer, issuer, clientID string, groups []string, now, notAfter time.Time, ttl time.Duration) (string, time.Time, error) {
	exp := now.Add(ttl)
	if notAfter.Before(exp) {
		exp = notAfter
	}
	payload, err := json.Marshal(agentTokenClaims{
		Issuer:   issuer,
		Subject:  clientID,
		Audience: clientID,
		Expiry:   exp.Unix(),
		IssuedAt: now.Unix(),
		Groups:   groups,
	})
	if err != nil {
		return "", exp, fmt.Errorf("marshal claims: %w", err)
	}
	signed, err := s.Sign(ctx, payload)
	if err != nil {
		return "", exp, fmt.Errorf("sign token: %w", err)
	}
	return signed, exp, nil
}

const (
	tokenExchangeGrant   = "urn:ietf:params:oauth:grant-type:token-exchange" // #nosec G101 -- an RFC 8693 URN, not a credential
	tokenTypeIDToken     = "urn:ietf:params:oauth:token-type:id_token"       // #nosec G101 -- an RFC 8693 URN, not a credential
	tokenTypeJWT         = "urn:ietf:params:oauth:token-type:jwt"            // #nosec G101 -- an RFC 8693 URN, not a credential
	tokenTypeAccessToken = "urn:ietf:params:oauth:token-type:access_token"   // #nosec G101 -- an RFC 8693 URN, not a credential
	// maxExchangeForm bounds what the wrap reads to choose a request: the
	// subject token's own 16 KiB limit is the verifier's, with room for the
	// other parameters.
	maxExchangeForm = 64 << 10
	// refusal is one body for every cause (RFC 8693 §2.2.2), so a caller
	// cannot probe which check failed.
	refusal = `{"error":"invalid_request"}`
)

var (
	errExchangeForm    = errors.New("dex: workload exchange form unparsable or too large")
	errExchangeRequest = errors.New("dex: workload exchange request malformed")
	errUpstreamExpired = errors.New("dex: upstream token already expired")
)

// workloadExchange takes the token-exchange grant for agent clients in front
// of Dex: an agent: client_id selects it, and every other
// request reaches Dex unchanged, so the fork needs no dispatch branch.
type workloadExchange struct {
	issuer string
	host   func(context.Context, WorkloadAttempt) (time.Duration, error)
	groups func(context.Context, WorkloadAttempt) ([]string, error)
	ttl    time.Duration
	now    func() time.Time
	rec    workloadRecorder
	tracer trace.Tracer
	// verify and signer exist only once Dex has started; initialise sets them
	// before the wrapped handler is reachable.
	verify func(ctx context.Context, connectorID, raw string) (WorkloadAttempt, error)
	signer signer.Signer
}

func (x *workloadExchange) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		form, taken, err := take(r)
		if !taken {
			next.ServeHTTP(w, r)
			return
		}
		x.exchange(w, r, form, err)
	})
}

// take reads the form to choose the request, then puts the body back so a
// request it leaves reaches Dex byte for byte. A form that fails to parse is
// still taken when what did parse names an agent client: a refusal there must
// not fall through to Dex's own exchange.
//
// Dex's ParseForm also reads the URL query, body first, so the choice does too:
// otherwise grant_type in the query would carry an agent request past the wrap.
// A taken request with any query is refused, because a token in a URL is
// written to proxy access logs, at rest (RFC 6749 §3.2 puts these in the body).
func take(r *http.Request) (url.Values, bool, error) {
	if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/token") {
		return nil, false, nil
	}
	var (
		form    url.Values
		formErr error
		size    int
	)
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err == nil && mt == "application/x-www-form-urlencoded" {
		buf, err := io.ReadAll(io.LimitReader(r.Body, maxExchangeForm+1))
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(buf), r.Body), r.Body}
		if err != nil {
			return nil, false, nil
		}
		form, formErr = url.ParseQuery(string(buf))
		size = len(buf)
	}
	query := r.URL.Query()
	pick := func(k string) string {
		if v := form.Get(k); v != "" {
			return v
		}
		return query.Get(k)
	}
	if pick("grant_type") != tokenExchangeGrant || !authn.LooksLikeAgentClientID(pick("client_id")) {
		return nil, false, nil
	}
	if form == nil || r.URL.RawQuery != "" || formErr != nil || size > maxExchangeForm {
		return nil, true, errExchangeForm
	}
	return form, true, nil
}

func (x *workloadExchange) exchange(w http.ResponseWriter, r *http.Request, form url.Values, formErr error) {
	ctx, span := x.tracer.Start(r.Context(), spanExchange)
	defer span.End()
	deny := func(reason string) {
		span.SetAttributes(attribute.String("workload.outcome", "deny"), attribute.String("workload.reason", reason))
		writeExchange(w, http.StatusBadRequest, []byte(refusal))
	}
	// An unparsable form has no attempt to record: its fields can't be trusted.
	if formErr != nil {
		deny("form")
		return
	}

	a := x.attempt(ctx, form)
	orgCap, err := x.host(ctx, a)
	switch {
	case errors.Is(a.Err, errExchangeRequest):
		deny("request")
		return
	case a.Err != nil:
		deny("unverified")
		return
	case err != nil:
		deny("refused")
		return
	}

	now := x.now()
	ttl, by := x.ttl, boundByServer
	if orgCap > 0 && orgCap < ttl {
		ttl, by = orgCap, boundByOrg
	}
	if a.Expiry.Before(now.Add(ttl)) {
		by = boundByUpstream
	}
	var groups []string
	if x.groups != nil {
		if groups, err = x.groups(ctx, a); err != nil {
			slog.WarnContext(ctx, "dex: workload groups not resolved", "client_id", a.ClientID, "err", err)
			deny("groups")
			return
		}
	}
	token, exp, err := mintAgentToken(ctx, x.signer, x.issuer, a.ClientID, groups, now, a.Expiry, ttl)
	if err != nil {
		slog.ErrorContext(ctx, "dex: workload token not signed", "client_id", a.ClientID, "err", err)
		span.SetStatus(codes.Error, "sign")
		span.SetAttributes(attribute.String("workload.outcome", "error"), attribute.String("workload.reason", "sign"))
		writeExchange(w, http.StatusInternalServerError, []byte(`{"error":"server_error"}`))
		return
	}
	// Whole seconds, rounded down, so expires_in never promises more than any
	// of the three limits allows.
	lifetime := exp.Sub(now).Truncate(time.Second)
	x.rec.tokenIssued(ctx, lifetime, by)
	span.SetAttributes(
		attribute.String("auth.org_id", agentOrg(a.ClientID)),
		attribute.String("workload.outcome", "allow"),
		attribute.String("workload.bound_by", string(by)),
		attribute.Int64("workload.ttl_s", int64(lifetime/time.Second)),
	)
	body, err := json.Marshal(struct { // #nosec G117 -- the token-exchange response exists to return this token
		AccessToken     string `json:"access_token"`
		IssuedTokenType string `json:"issued_token_type"`
		TokenType       string `json:"token_type"`
		ExpiresIn       int64  `json:"expires_in"`
	}{token, tokenTypeAccessToken, "Bearer", int64(lifetime / time.Second)})
	if err != nil {
		writeExchange(w, http.StatusInternalServerError, []byte(`{"error":"server_error"}`))
		return
	}
	writeExchange(w, http.StatusOK, body)
}

// attempt is what the host decides on: the verified claims, or Err with every
// claim zeroed, so a host that forgets to check Err still has nothing to bind.
func (x *workloadExchange) attempt(ctx context.Context, form url.Values) WorkloadAttempt {
	refused := WorkloadAttempt{ConnectorID: form.Get("connector_id"), ClientID: form.Get("client_id")}
	raw := form.Get("subject_token")
	switch {
	case refused.ConnectorID == "" || raw == "",
		form.Get("subject_token_type") != tokenTypeIDToken && form.Get("subject_token_type") != tokenTypeJWT,
		form.Has("requested_token_type") && form.Get("requested_token_type") != tokenTypeAccessToken:
		refused.Err = errExchangeRequest
		return refused
	}

	// The verifier records verify_duration itself; recording it here too
	// counted every attempt twice.
	vctx, span := x.tracer.Start(ctx, spanVerify)
	a, err := x.verify(vctx, refused.ConnectorID, raw)
	if err == nil {
		err = a.Err
	}
	span.End()

	if err == nil && !a.Expiry.After(x.now()) {
		err = errUpstreamExpired
	}
	if err != nil {
		refused.Err = err
		return refused
	}
	a.ConnectorID, a.ClientID = refused.ConnectorID, refused.ClientID
	return a
}

func writeExchange(w http.ResponseWriter, status int, body []byte) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// agentOrg is the org segment of agent:<org_id>:<uuid>; the host has already
// bound the client to that org, so it is safe to label the span with.
func agentOrg(clientID string) string {
	org, _, _ := authn.ParseAgentClientID(clientID)
	return org
}
