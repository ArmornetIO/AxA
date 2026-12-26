package access

import (
	"context"
	"errors"

	"github.com/ArmornetIO/axa/secrets"
)

// SecretPolicyConfig is what SecretPolicy needs from the host. Every field is
// required: the model's vocabulary and how a caller is named in it are the
// host's.
type SecretPolicyConfig struct {
	Service *Service
	// ObjectType and Relation are the host model's words for a secret and for
	// reading one.
	ObjectType string
	Relation   string
	// Subject maps a proven caller to a graph subject. A zero Subject refuses.
	Subject func(secrets.Caller) Subject
}

// SecretPolicy is a secrets.Grants decided by the pipeline: one declared
// relation, one Decision and one record through the Service's sink per read.
// The name the broker passes becomes the object id, so a host that keeps
// secret names out of its graph passes an opaque id.
func SecretPolicy(cfg SecretPolicyConfig) (secrets.Grants, error) {
	if cfg.Service == nil || cfg.ObjectType == "" || cfg.Relation == "" || cfg.Subject == nil {
		return nil, errors.New("access: secret policy needs a service, an object type, a relation and a subject mapping")
	}
	return secretPolicy{cfg}, nil
}

type secretPolicy struct{ cfg SecretPolicyConfig }

func (p secretPolicy) Allowed(ctx context.Context, c secrets.Caller, name string) error {
	d := p.cfg.Service.Authorize(ctx, Request{
		Subject: p.cfg.Subject(c),
		// Not an HTTP route: the pattern is the object type, so every secret
		// read groups under one action in the decision record.
		Action:   Action{Method: "READ", Pattern: p.cfg.ObjectType},
		Resource: Resource{Type: p.cfg.ObjectType, ID: name},
		Rule:     Rule{Declared: true, Relation: p.cfg.Relation},
	})
	switch d.Outcome {
	case Permit:
		return nil
	case Unavailable:
		return secrets.ErrUnavailable
	default:
		return secrets.ErrRefused
	}
}
