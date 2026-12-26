package azure

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"

	"github.com/ArmornetIO/axa/secrets"
)

type fakeAPI struct {
	props   map[string][]*azsecrets.SecretProperties
	listErr error
	gets    []string
}

func (f *fakeAPI) get(_ context.Context, vault, name, version string) (string, error) {
	f.gets = append(f.gets, vault+"/"+name+"/"+version)
	return "v", nil
}

func (f *fakeAPI) list(_ context.Context, vault string) ([]*azsecrets.SecretProperties, error) {
	return f.props[vault], f.listErr
}

func TestRead(t *testing.T) {
	f := &fakeAPI{}
	s := newStore(f, Config{})
	got, err := s.Read(context.Background(), "https://acme"+VaultSuffix+"/secrets/smtp/0123456789abcdef0123456789abcdef")
	if err != nil || string(got) != "v" || f.gets[0] != "acme/smtp/0123456789abcdef0123456789abcdef" {
		t.Fatalf("Read = %q, %v, %v", got, err, f.gets)
	}
	for _, loc := range []string{
		"https://acme.evil.example/secrets/smtp",
		"https://acme.vault.azure.net.evil.example/secrets/smtp",
		"http://acme" + VaultSuffix + "/secrets/smtp",
		"https://acme" + VaultSuffix + "/keys/smtp",
	} {
		if _, err := s.Read(context.Background(), loc); !errors.Is(err, ErrNotReadable) {
			t.Errorf("Read(%q) err = %v, want ErrNotReadable", loc, err)
		}
	}
}

func TestList(t *testing.T) {
	updated := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC)
	vendor := "stripe"
	id := azsecrets.ID("https://acme" + VaultSuffix + "/secrets/stripe-key/0123")
	f := &fakeAPI{props: map[string][]*azsecrets.SecretProperties{"acme": {{
		ID:         &id,
		Attributes: &azsecrets.SecretAttributes{Updated: &updated},
		Tags:       map[string]*string{"armornet-vendor": &vendor},
	}}}}
	got, err := newStore(f, Config{Vaults: []string{"acme"}}).List(context.Background())
	if err != nil || len(got) != 1 {
		t.Fatalf("List = %+v, %v", got, err)
	}
	if got[0].Location != "https://acme"+VaultSuffix+"/secrets/stripe-key" || !got[0].Changed.Equal(updated) || got[0].Tags["armornet-vendor"] != "stripe" {
		t.Errorf("entry = %+v", got[0])
	}
	if len(f.gets) != 0 {
		t.Fatal("List read a value")
	}
}

func TestListDenied(t *testing.T) {
	f := &fakeAPI{listErr: &azcore.ResponseError{StatusCode: http.StatusForbidden}}
	if _, err := newStore(f, Config{Vaults: []string{"acme"}}).List(context.Background()); !errors.Is(err, secrets.ErrListDenied) {
		t.Fatalf("err = %v, want ErrListDenied", err)
	}
}
