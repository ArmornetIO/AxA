package gcp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/secretmanager/apiv1/secretmanagerpb"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/ArmornetIO/axa/secrets"
)

type fakeAPI struct {
	data     []byte
	err      error
	list     map[string][]*secretmanagerpb.Secret
	listErr  error
	versions map[string]*secretmanagerpb.SecretVersion
	accessed *int
}

func (f fakeAPI) listSecrets(_ context.Context, project string) ([]*secretmanagerpb.Secret, error) {
	return f.list[project], f.listErr
}

func (f fakeAPI) newestVersion(_ context.Context, secret string) (*secretmanagerpb.SecretVersion, error) {
	return f.versions[secret], nil
}

func (f fakeAPI) AccessSecretVersion(context.Context, *secretmanagerpb.AccessSecretVersionRequest, ...gax.CallOption) (*secretmanagerpb.AccessSecretVersionResponse, error) {
	if f.accessed != nil {
		*f.accessed++
	}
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

func TestList(t *testing.T) {
	created := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	changed := created.Add(72 * time.Hour)
	next := created.Add(90 * 24 * time.Hour)
	accessed := 0
	f := fakeAPI{
		accessed: &accessed,
		list: map[string][]*secretmanagerpb.Secret{"acme": {{
			Name:        "projects/acme/secrets/stripe-live",
			CreateTime:  timestamppb.New(created),
			Labels:      map[string]string{"team": "payments"},
			Annotations: map[string]string{"armornet-vendor": "stripe", "owner": "free text"},
			Rotation:    &secretmanagerpb.Rotation{NextRotationTime: timestamppb.New(next), RotationPeriod: durationpb.New(30 * 24 * time.Hour)},
		}}},
		versions: map[string]*secretmanagerpb.SecretVersion{"projects/acme/secrets/stripe-live": {CreateTime: timestamppb.New(changed)}},
	}
	got, err := newStore(f, Config{Projects: []string{"acme"}}).List(context.Background())
	if err != nil || len(got) != 1 {
		t.Fatalf("List = %+v, %v", got, err)
	}
	e := got[0]
	if e.Location != "projects/acme/secrets/stripe-live" || !e.Changed.Equal(changed) || !e.RotationEnabled ||
		!e.Rotated.Equal(next.Add(-30*24*time.Hour)) {
		t.Errorf("entry = %+v", e)
	}
	if e.Tags["team"] != "payments" || e.Tags["armornet-vendor"] != "stripe" || e.Tags["owner"] != "" {
		t.Errorf("tags = %v; want labels and armornet- annotations only", e.Tags)
	}
	if accessed != 0 {
		t.Fatalf("List read %d values; it must never access a version", accessed)
	}
}

func TestListDenied(t *testing.T) {
	f := fakeAPI{listErr: status.Error(codes.PermissionDenied, "projects/acme leaked")}
	_, err := newStore(f, Config{Projects: []string{"acme"}}).List(context.Background())
	if !errors.Is(err, secrets.ErrListDenied) || strings.Contains(err.Error(), "leaked") {
		t.Fatalf("err = %v, want ErrListDenied without upstream text", err)
	}
}

func TestSecretOf(t *testing.T) {
	if got := SecretOf("projects/p/secrets/s/versions/latest"); got != "projects/p/secrets/s" {
		t.Fatalf("SecretOf = %q", got)
	}
}
