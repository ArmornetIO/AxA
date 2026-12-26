package clients

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"slices"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"

	"github.com/ArmornetIO/axa/access"
	"github.com/ArmornetIO/axa/authn"
	"github.com/ArmornetIO/axa/dex"
)

// Reasons are a closed set: an enum, so
// the audit record can never carry a subject or audience.
const (
	reasonOK             = "ok"
	reasonUnverified     = "unverified"
	reasonNoBinding      = "no_binding"
	reasonClientMismatch = "client_mismatch"
	reasonAudience       = "audience"
	reasonUnavailable    = "unavailable"
)

var errRefused = errors.New("clients: workload exchange refused")

var (
	ErrWorkloadBindingExists   = errors.New("clients: workload binding exists")
	ErrWorkloadBindingNotFound = errors.New("clients: workload binding not found")
	// ErrConnectorNotOwned reads as "not found" so a caller cannot probe
	// whether another org's connector id exists.
	ErrConnectorNotOwned = errors.New("clients: connector not found")
)

// WorkloadBinding lets a token from an org's own OIDC connector, for Subject
// and Audience, sign in as agent client ClientID.
type WorkloadBinding struct {
	ID, OrgID, ClientID, ConnectorID, Subject, Audience string
	// CreatedBy is a user id, or "" once that user is deleted.
	CreatedBy string
	CreatedAt time.Time
}

// WorkloadStore keeps an org's agent sign-in settings: workload bindings,
// whether each client may still sign in with its secret, and the org's cap on
// an exchanged token's life. pgstore.WorkloadStore is the Postgres one.
type WorkloadStore interface {
	WorkloadReader
	ListBindings(ctx context.Context, orgID, clientID string) ([]WorkloadBinding, error)
	// CreateBinding fails with ErrConnectorNotOwned unless the connector is an
	// OIDC connector of b.OrgID and the client is b.OrgID's, and with
	// ErrWorkloadBindingExists when the (connector, subject) pair already
	// names a client.
	CreateBinding(ctx context.Context, b WorkloadBinding) (WorkloadBinding, error)
	// DeleteBinding fails with ErrWorkloadBindingNotFound.
	DeleteBinding(ctx context.Context, orgID, clientID, id string) error
	// SecretSignIn is false once the client's secret was discarded.
	SecretSignIn(ctx context.Context, orgID, clientID string) (bool, error)
	SetSecretSignIn(ctx context.Context, orgID, clientID, userID string, on bool) error
	// SetTokenTTL caps the org's exchanged tokens; 0 removes the cap.
	SetTokenTTL(ctx context.Context, orgID, userID string, ttl time.Duration) error
}

// WorkloadReader is all the token exchange needs; it writes nothing.
type WorkloadReader interface {
	Binding(ctx context.Context, connectorID, subject string) (WorkloadBinding, error)
	// TokenTTL is 0 when the org set no cap.
	TokenTTL(ctx context.Context, orgID string) (time.Duration, error)
}

// Workloads is the host half of the agent token exchange: the broker has
// verified the org IdP's token, and this decides whether it may sign in as the
// client it names.
type Workloads struct {
	Store WorkloadReader
	Audit access.Sink
	// Meter nil uses the global provider.
	Meter metric.Meter
	// MetricPrefix names the exchange counter "<prefix>.workload.exchanges";
	// empty is "axa".
	MetricPrefix string
}

// Admit is dex.Config.Workload. On a yes it returns the binding org's own
// token cap (0 = none). Every call records exactly one decision, so a refusal
// is never silent.
func (w Workloads) Admit(ctx context.Context, a dex.WorkloadAttempt) (time.Duration, error) {
	ctx, span := otel.Tracer("axa/clients").Start(ctx, "clients.workload.admit")
	defer span.End()

	orgCap, b, reason, err := w.decide(ctx, a)
	outcome := "deny"
	if reason == reasonOK {
		outcome = "allow"
	}
	w.record(a, b, reason)
	span.SetAttributes(attribute.String("workload.outcome", outcome), attribute.String("workload.reason", reason))
	w.count(ctx, outcome, reason)
	if err != nil {
		span.SetStatus(codes.Error, reason)
		return 0, err
	}
	if b.OrgID != "" {
		span.SetAttributes(attribute.String("auth.org_id", b.OrgID))
	}
	return orgCap, nil
}

// decide returns the binding it matched (zero when none), so the record can
// name the credential and its org only when the database said so: the
// request's client_id is the caller's claim, not a fact.
func (w Workloads) decide(ctx context.Context, a dex.WorkloadAttempt) (time.Duration, WorkloadBinding, string, error) {
	if a.Err != nil {
		return 0, WorkloadBinding{}, reasonUnverified, errRefused
	}
	b, err := w.Store.Binding(ctx, a.ConnectorID, a.Subject)
	if errors.Is(err, ErrWorkloadBindingNotFound) {
		return 0, WorkloadBinding{}, reasonNoBinding, errRefused
	}
	if err != nil {
		slog.ErrorContext(ctx, "clients: workload binding lookup failed", "err", err)
		return 0, WorkloadBinding{}, reasonUnavailable, errRefused
	}
	if b.ClientID != a.ClientID {
		return 0, b, reasonClientMismatch, errRefused
	}
	if !slices.Contains(a.Audience, b.Audience) {
		return 0, b, reasonAudience, errRefused
	}
	orgCap, err := w.Store.TokenTTL(ctx, b.OrgID)
	if err != nil {
		// Minting without the org's cap could outlive what the org chose.
		slog.ErrorContext(ctx, "clients: org workload cap not read", "org_id", b.OrgID, "err", err)
		return 0, b, reasonUnavailable, errRefused
	}
	return orgCap, b, reasonOK, nil
}

func (w Workloads) record(a dex.WorkloadAttempt, b WorkloadBinding, reason string) {
	if w.Audit == nil {
		return
	}
	d := access.Decision{
		ID:       newDecisionID(),
		Action:   access.Action{Method: "POST", Pattern: "agent.exchange"},
		Resource: access.Resource{Type: "connector", ID: a.ConnectorID},
		Outcome:  access.Refuse,
		Reason:   reason,
		At:       time.Now(),
	}
	if orgID, agentUUID, ok := authn.ParseAgentClientID(b.ClientID); ok {
		d.Resource = access.Resource{Type: "agent_client", ID: agentUUID}
		d.Subject = &access.Subject{Kind: access.KindMachine, ID: agentUUID, OrgID: orgID}
	}
	switch reason {
	case reasonOK:
		d.Outcome, d.Allowed = access.Permit, true
	case reasonUnavailable:
		d.Outcome = access.Unavailable
	}
	w.Audit.Emit(d)
}

func (w Workloads) count(ctx context.Context, outcome, reason string) {
	m := w.Meter
	if m == nil {
		m = otel.Meter("axa/clients")
	}
	// The SDK hands back the same instrument per name, and an exchange happens
	// about once an hour per agent, so this is not worth a cache.
	c, err := m.Int64Counter(cmp.Or(w.MetricPrefix, "axa")+".workload.exchanges",
		metric.WithDescription("Agent token exchanges by outcome and reason"),
		metric.WithUnit("{exchange}"))
	if err != nil {
		return
	}
	c.Add(ctx, 1, metric.WithAttributes(attribute.String("outcome", outcome), attribute.String("reason", reason)))
}

func newDecisionID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails on supported platforms
	return hex.EncodeToString(b[:])
}
