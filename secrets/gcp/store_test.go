package gcp

import (
	"context"
	"errors"
	"strings"
	"testing"

	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/ArmornetIO/axa/secrets"
)

type fakeAPI struct {
	data []byte
	err  error
}

func (f fakeAPI) AccessSecretVersion(context.Context, *secretmanagerpb.AccessSecretVersionRequest, ...gax.CallOption) (*secretmanagerpb.AccessSecretVersionResponse, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &secretmanagerpb.AccessSecretVersionResponse{Payload: &secretmanagerpb.SecretPayload{Data: f.data}}, nil
}

func TestRead(t *testing.T) {
	ctx := context.Background()
	got, err := newStore(fakeAPI{data: []byte("v")}, Config{}).Read(ctx, "projects/p/secrets/s/versions/1")
	if err != nil || string(got) != "v" {
		t.Fatalf("Read = %q, %v", got, err)
	}

	for code, want := range map[codes.Code]error{
		codes.NotFound:          ErrNotReadable,
		codes.PermissionDenied:  ErrNotReadable,
		codes.Unavailable:       secrets.ErrUnavailable,
		codes.ResourceExhausted: secrets.ErrUnavailable,
	} {
		_, err := newStore(fakeAPI{err: status.Error(code, "projects/p/secrets/s leaked text")}, Config{}).Read(ctx, "x")
		if !errors.Is(err, want) {
			t.Errorf("%s: err = %v, want %v", code, err, want)
		}
		if err != nil && strings.Contains(err.Error(), "leaked text") {
			t.Errorf("%s: upstream text reached the error: %v", code, err)
		}
	}
}
