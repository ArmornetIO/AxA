package aws

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"
	"github.com/aws/smithy-go"

	"github.com/ArmornetIO/axa/secrets"
)

type fakeAPI struct {
	pages   []*secretsmanager.ListSecretsOutput
	listErr error
	readErr error
	reads   int
}

func (f *fakeAPI) GetSecretValue(context.Context, *secretsmanager.GetSecretValueInput, ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
	f.reads++
	if f.readErr != nil {
		return nil, f.readErr
	}
	return &secretsmanager.GetSecretValueOutput{SecretString: sdk.String("v")}, nil
}

func (f *fakeAPI) ListSecrets(_ context.Context, in *secretsmanager.ListSecretsInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.ListSecretsOutput, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	i := 0
	if in.NextToken != nil {
		i = 1
	}
	return f.pages[i], nil
}

func TestRead(t *testing.T) {
	f := &fakeAPI{}
	got, err := newStore(f, Config{}).Read(context.Background(), "arn:aws:secretsmanager:us-east-1:1:secret:x")
	if err != nil || string(got) != "v" {
		t.Fatalf("Read = %q, %v", got, err)
	}
	f.readErr = &smithy.GenericAPIError{Code: "ResourceNotFoundException", Message: "arn leaked"}
	_, err = newStore(f, Config{}).Read(context.Background(), "x")
	if !errors.Is(err, ErrNotReadable) || strings.Contains(err.Error(), "leaked") {
		t.Fatalf("err = %v, want ErrNotReadable without upstream text", err)
	}
	f.readErr = &smithy.GenericAPIError{Code: "ThrottlingException"}
	if _, err := newStore(f, Config{}).Read(context.Background(), "x"); !errors.Is(err, secrets.ErrUnavailable) {
		t.Fatalf("throttled err = %v, want ErrUnavailable", err)
	}
}

func TestList(t *testing.T) {
	rotated := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	f := &fakeAPI{pages: []*secretsmanager.ListSecretsOutput{
		{SecretList: []types.SecretListEntry{{
			ARN:             sdk.String("arn:aws:secretsmanager:us-east-1:1:secret:stripe-AbC"),
			LastRotatedDate: &rotated,
			RotationEnabled: sdk.Bool(true),
			Tags:            []types.Tag{{Key: sdk.String("armornet-vendor"), Value: sdk.String("stripe")}},
		}}, NextToken: sdk.String("p2")},
		{SecretList: []types.SecretListEntry{{ARN: sdk.String("arn:aws:secretsmanager:us-east-1:1:secret:slack-XyZ")}}},
	}}
	got, err := newStore(f, Config{}).List(context.Background())
	if err != nil || len(got) != 2 {
		t.Fatalf("List = %+v, %v", got, err)
	}
	if !got[0].Rotated.Equal(rotated) || !got[0].RotationEnabled || got[0].Tags["armornet-vendor"] != "stripe" {
		t.Errorf("entry = %+v", got[0])
	}
	if f.reads != 0 {
		t.Fatalf("List read %d values; it must never call GetSecretValue", f.reads)
	}
}

func TestListDenied(t *testing.T) {
	f := &fakeAPI{listErr: &smithy.GenericAPIError{Code: "AccessDeniedException"}}
	if _, err := newStore(f, Config{}).List(context.Background()); !errors.Is(err, secrets.ErrListDenied) {
		t.Fatalf("err = %v, want ErrListDenied", err)
	}
}

func TestGoogleIDToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" || r.URL.Query().Get("audience") != "sts.amazonaws.com" {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte("id-token"))
	}))
	defer srv.Close()
	tok, err := googleIDToken{client: srv.Client(), audience: "sts.amazonaws.com", endpoint: srv.URL}.GetIdentityToken()
	if err != nil || string(tok) != "id-token" {
		t.Fatalf("token = %q, %v", tok, err)
	}
}

func TestNewRefusesBadSources(t *testing.T) {
	for _, c := range []Config{
		{Region: "us-east-1", Source: "env"},
		{Region: "us-east-1", Source: SourceWebIdentity},
		{Source: SourceIMDS},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("New(%+v) succeeded", c)
		}
	}
}
