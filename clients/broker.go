package clients

import (
	"context"

	"github.com/ArmornetIO/axa"
)

// FromBroker is b's client store, asked for on every call. A broker has no
// store until it has started, which is after a host wires its routes, so one
// taken at wiring time stays nil.
func FromBroker(b axa.Broker) axa.ClientStore { return late{b} }

type late struct{ b axa.Broker }

func (l late) Create(ctx context.Context, c axa.Client) (string, error) {
	return l.b.Clients().Create(ctx, c)
}
func (l late) List(ctx context.Context) ([]axa.Client, error) { return l.b.Clients().List(ctx) }
func (l late) Get(ctx context.Context, id string) (axa.Client, error) {
	return l.b.Clients().Get(ctx, id)
}
func (l late) Update(ctx context.Context, c axa.Client) error { return l.b.Clients().Update(ctx, c) }
func (l late) Delete(ctx context.Context, id string) error    { return l.b.Clients().Delete(ctx, id) }
func (l late) RotateSecret(ctx context.Context, id string) (string, error) {
	return l.b.Clients().RotateSecret(ctx, id)
}
