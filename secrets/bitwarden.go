package secrets

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// BitwardenStoreConfig reads one organization's Bitwarden Secrets Manager
// secrets with a machine account access token the host resolved. Bitwarden
// encrypts names and values end to end, so the token also carries the key
// that decrypts the organization's key; both stay on the host.
type BitwardenStoreConfig struct {
	Token        TokenFunc
	Organization string
	// Address is a self-hosted server (its /api and /identity); empty is
	// Bitwarden's cloud.
	Address string
	Client  *http.Client
}

type bitwardenStore struct {
	api, identity, org string
	token              TokenFunc
	client             *http.Client

	mu      sync.Mutex
	bearer  string
	orgKey  symKey
	expires time.Time
}

// NewBitwardenStore builds a store for cfg. A location is a secret id.
func NewBitwardenStore(cfg BitwardenStoreConfig) (Store, error) {
	if cfg.Token == nil || cfg.Organization == "" {
		return nil, errors.New("secrets: bitwarden needs a token and an organization id")
	}
	s := &bitwardenStore{api: "https://api.bitwarden.com", identity: "https://identity.bitwarden.com",
		org: cfg.Organization, token: cfg.Token, client: defaultClient(cfg.Client)}
	if cfg.Address != "" {
		base, err := httpsBase(cfg.Address)
		if err != nil {
			return nil, err
		}
		s.api, s.identity = base+"/api", base+"/identity"
	}
	return s, nil
}

// symKey is Bitwarden's 64-byte symmetric key: AES-256 then HMAC-SHA256.
type symKey struct{ enc, mac []byte }

// accessToken is "0.<id>.<client secret>:<base64 16-byte key>".
type accessToken struct {
	id, secret string
	key        []byte
}

func parseAccessToken(t string) (accessToken, error) {
	cred, keyB64, ok := strings.Cut(strings.TrimSpace(t), ":")
	parts := strings.Split(cred, ".")
	if !ok || len(parts) != 3 || parts[0] != "0" {
		return accessToken{}, errors.New("secrets: bitwarden access token is malformed")
	}
	key, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil || len(key) != 16 {
		return accessToken{}, errors.New("secrets: bitwarden access token key is malformed")
	}
	return accessToken{id: parts[1], secret: parts[2], key: key}, nil
}

// tokenKey stretches the access token's key the way Bitwarden's SDK does:
// HKDF-SHA256 with salt "bitwarden-accesstoken" and info "sm-access-token".
func tokenKey(key []byte) (symKey, error) {
	b, err := hkdf.Key(sha256.New, key, []byte("bitwarden-accesstoken"), "sm-access-token", 64)
	if err != nil {
		return symKey{}, err
	}
	return symKey{enc: b[:32], mac: b[32:]}, nil
}

// decrypt opens an EncString of type 2: "2.<iv>|<ciphertext>|<mac>", AES-256-CBC
// with an HMAC-SHA256 over iv||ciphertext, checked before decrypting.
func decrypt(k symKey, s string) ([]byte, error) {
	body, ok := strings.CutPrefix(s, "2.")
	parts := strings.Split(body, "|")
	if !ok || len(parts) != 3 {
		return nil, errors.New("secrets: bitwarden: unsupported encryption type")
	}
	var raw [3][]byte
	for i, p := range parts {
		b, err := base64.StdEncoding.DecodeString(p)
		if err != nil {
			return nil, errors.New("secrets: bitwarden: malformed ciphertext")
		}
		raw[i] = b
	}
	iv, ct, tag := raw[0], raw[1], raw[2]
	m := hmac.New(sha256.New, k.mac)
	m.Write(iv)
	m.Write(ct)
	if !hmac.Equal(m.Sum(nil), tag) {
		return nil, errors.New("secrets: bitwarden: ciphertext failed its MAC")
	}
	if len(iv) != aes.BlockSize || len(ct) == 0 || len(ct)%aes.BlockSize != 0 {
		return nil, errors.New("secrets: bitwarden: malformed ciphertext")
	}
	block, err := aes.NewCipher(k.enc)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ct)
	pad := int(out[len(out)-1])
	if pad == 0 || pad > aes.BlockSize || pad > len(out) {
		return nil, errors.New("secrets: bitwarden: bad padding")
	}
	return out[:len(out)-pad], nil
}

// session signs in with the client credentials and opens the organization
// key from the encrypted payload the identity server returns.
func (s *bitwardenStore) session(ctx context.Context) (string, symKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bearer != "" && time.Now().Before(s.expires) {
		return s.bearer, s.orgKey, nil
	}
	raw, err := s.token(ctx)
	if err != nil {
		return "", symKey{}, err
	}
	at, err := parseAccessToken(raw)
	if err != nil {
		return "", symKey{}, err
	}
	var out struct {
		AccessToken      string `json:"access_token"`
		ExpiresIn        int    `json:"expires_in"`
		EncryptedPayload string `json:"encrypted_payload"`
	}
	form := url.Values{"grant_type": {"client_credentials"}, "scope": {"api.secrets"}, "client_id": {at.id}, "client_secret": {at.secret}}.Encode()
	if err := do(ctx, s.client, call{method: http.MethodPost, url: s.identity + "/connect/token", form: form, out: &out}); err != nil {
		return "", symKey{}, fmt.Errorf("bitwarden login: %w", err)
	}
	tk, err := tokenKey(at.key)
	if err != nil {
		return "", symKey{}, err
	}
	payload, err := decrypt(tk, out.EncryptedPayload)
	if err != nil {
		return "", symKey{}, err
	}
	var p struct {
		EncryptionKey string `json:"encryptionKey"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return "", symKey{}, errors.New("secrets: bitwarden: malformed payload")
	}
	kb, err := base64.StdEncoding.DecodeString(p.EncryptionKey)
	if err != nil || len(kb) != 64 {
		return "", symKey{}, errors.New("secrets: bitwarden: malformed organization key")
	}
	ttl := time.Duration(out.ExpiresIn) * time.Second
	if ttl <= sessionSlack {
		ttl = 5 * time.Minute
	}
	s.bearer, s.orgKey, s.expires = out.AccessToken, symKey{enc: kb[:32], mac: kb[32:]}, time.Now().Add(ttl-sessionSlack)
	return s.bearer, s.orgKey, nil
}

func (s *bitwardenStore) get(ctx context.Context, u string, out any) (symKey, error) {
	bearer, key, err := s.session(ctx)
	if err != nil {
		return symKey{}, err
	}
	err = do(ctx, s.client, call{method: http.MethodGet, url: u, header: http.Header{"Authorization": {"Bearer " + bearer}}, out: out})
	if errors.Is(err, errDenied) {
		s.mu.Lock()
		s.bearer = ""
		s.mu.Unlock()
	}
	return key, err
}

func (s *bitwardenStore) Read(ctx context.Context, location string) ([]byte, error) {
	if location == "" || strings.ContainsAny(location, "/?#") {
		return nil, fmt.Errorf("%w: location is not a secret id", ErrNotReadable)
	}
	var sec struct {
		Value string `json:"value"`
	}
	key, err := s.get(ctx, s.api+"/secrets/"+url.PathEscape(location), &sec)
	if err != nil {
		return nil, readErr(err)
	}
	return decrypt(key, sec.Value)
}

// List reads the organization's secret identifiers: ids, encrypted names and
// dates, never a value. Names are decrypted only to tag the entry.
func (s *bitwardenStore) List(ctx context.Context) ([]Entry, error) {
	var out struct {
		Secrets []struct {
			ID           string    `json:"id"`
			Key          string    `json:"key"`
			CreationDate time.Time `json:"creationDate"`
			RevisionDate time.Time `json:"revisionDate"`
		} `json:"secrets"`
	}
	key, err := s.get(ctx, s.api+"/organizations/"+url.PathEscape(s.org)+"/secrets", &out)
	if err != nil {
		return nil, listErr(err)
	}
	entries := make([]Entry, 0, len(out.Secrets))
	for _, sec := range out.Secrets {
		e := Entry{Location: sec.ID, Created: sec.CreationDate, Changed: sec.RevisionDate}
		if name, err := decrypt(key, sec.Key); err == nil && len(name) > 0 {
			e.Tags = make(map[string]string, 1)
			e.Tags["name"] = string(name)
		}
		entries = append(entries, e)
	}
	return entries, nil
}
