package authn

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// ClientTokenProvider authenticates OIDC tokens the issuer minted for one
// client: a CLI that signed a person in with the device grant, say. With
// dex.Config.DeviceApprover set, such a token is granted only to a code
// approved from a live session by the same person, so it stands for that
// sign-in, second factor included.
//
// The token is the person's and spans every org they belong to, so the org a
// request acts in rides beside it in OrgHeader. The host's org-scope check
// still refuses an org the person is not a member of.
type ClientTokenProvider struct {
	Verifier *oidc.IDTokenVerifier
	// ClientID is the audience a token must carry; any other client's token is
	// refused, not passed on, since the verifier accepted its signature.
	ClientID string
	// OrgHeader names the request header carrying the org pick. Empty means
	// no pick: the claims carry no org.
	OrgHeader string
	// Method labels the span (auth.<Method>.validate) and auth.method;
	// defaults to "client_token".
	Method string
}

type clientTokenClaims struct{ subject, orgID string }

func (c *clientTokenClaims) Subject() string  { return c.subject }
func (c *clientTokenClaims) OrgID() string    { return c.orgID }
func (c *clientTokenClaims) Groups() []string { return nil }

// Authenticate owns only bearer JWTs: agent tokens are claimed earlier in a
// chain, and PATs are not JWTs.
func (p *ClientTokenProvider) Authenticate(ctx context.Context, r *http.Request) (Claims, error) {
	raw := BearerToken(r)
	if p.Verifier == nil || strings.Count(raw, ".") != 2 {
		return nil, ErrNoCredential
	}
	method := cmp.Or(p.Method, "client_token")
	ctx, span := otel.Tracer("armornet/auth").Start(ctx, "auth."+method+".validate",
		trace.WithSpanKind(trace.SpanKindInternal),
		trace.WithAttributes(attribute.String("auth.method", method)),
	)
	defer span.End()

	tok, err := p.Verifier.Verify(ctx, raw)
	if err != nil {
		span.SetStatus(codes.Error, "token verification failed")
		return nil, fmt.Errorf("%w: %v", ErrUnauthorized, err)
	}
	if p.ClientID == "" || !slices.Contains(tok.Audience, p.ClientID) {
		span.SetStatus(codes.Error, "token not issued to "+p.ClientID)
		return nil, fmt.Errorf("%w: token not issued to %s", ErrUnauthorized, p.ClientID)
	}
	span.SetAttributes(attribute.String("auth.subject", tok.Subject))
	org := ""
	if p.OrgHeader != "" {
		org = r.Header.Get(p.OrgHeader)
	}
	return &clientTokenClaims{subject: tok.Subject, orgID: org}, nil
}
