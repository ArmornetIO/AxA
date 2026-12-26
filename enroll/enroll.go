// Package enroll is a device authorization grant (RFC 8628) whose result is a
// client credential instead of the approver's tokens. A machine with no identity
// asks for a code, a person signed in to the host approves it for one of their
// tenants, and the machine collects a client_id and secret exactly once.
//
// Dex's device grant (axa/dex, Config.DeviceApprover) is the other half: it
// hands the device the approving PERSON's tokens. A machine enrolled here runs
// as itself, owned by the tenant it was approved for, not by whoever clicked.
//
// The host decides who may approve for which tenant and mints the credential;
// this package owns the codes, the sealed pending state and the one handover.
package enroll

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/ArmornetIO/axa"
)

// GrantType is RFC 8628's device code grant, polled at the token endpoint.
const GrantType = "urn:ietf:params:oauth:grant-type:device_code"

// TTL bounds how long a machine waits for approval.
const TTL = 10 * time.Minute

// pollInterval is the cadence, in seconds, the machine is told to poll at.
const pollInterval = 3

var (
	ErrBadHostname = errors.New("enroll: hostname must be 1-253 letters, digits, '.', '-' or '_'")
	// ErrNotFound covers expired, already approved and never issued alike: an
	// approver cannot act on any of them, and telling them apart helps a guesser.
	ErrNotFound = errors.New("enroll: this code has expired or was already used")
)

// hostnameRe limits what an unauthenticated caller can make the approval
// screen display.
var hostnameRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}$`)

// userCodeAlphabet is RFC 8628's no-vowel, no-lookalike set.
const userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"

// Credentials is what the machine collects once approved.
type Credentials = axa.Credentials

// Minter is the host's credential issuer. Revoke undoes a Mint whose
// credentials nobody will ever collect.
type Minter interface {
	Mint(ctx context.Context, orgID, name string) (Credentials, error)
	Revoke(ctx context.Context, clientID string) error
}

// Row is one enrollment as stored. ID is sha256(device code), so a leaked row
// cannot be polled; Sealed holds the hostname and, once approved, the
// credentials.
type Row struct {
	ID        string
	UserCode  string
	Sealed    []byte
	ExpiresAt time.Time
}

// ClaimState is what a poll found.
type ClaimState int

const (
	// Gone: expired, already collected, or never issued.
	Gone ClaimState = iota
	Pending
	Claimed
)

// Store persists enrollments (pgstore.EnrollmentStore). Every method ignores
// expired rows.
type Store interface {
	Insert(ctx context.Context, r Row) error
	// Pending returns an unapproved row's payload by user code.
	Pending(ctx context.Context, userCode string) (sealed []byte, found bool, err error)
	// Approve records orgID and replaces the payload of an unapproved row; false
	// when none matched, which makes approval single-use.
	Approve(ctx context.Context, userCode, orgID string, sealed []byte) (bool, error)
	// Claim deletes and returns an approved row by ID, so credentials are handed
	// out once; otherwise it reports whether the row is still pending.
	Claim(ctx context.Context, id string) (sealed []byte, state ClaimState, err error)
}

type Config struct {
	Store Store
	// Sealer is required: an approved row holds a client secret.
	Sealer axa.ConfigSealer
	Minter Minter
	// VerificationURI is where a person approves; the user code is appended as
	// ?code=. It may be origin-relative, and the client resolves it against the
	// origin it called, so a deployment needs no public URL configured.
	VerificationURI string
}

type Service struct {
	cfg Config
}

func New(cfg Config) (*Service, error) {
	if cfg.Store == nil || cfg.Sealer == nil || cfg.Minter == nil || cfg.VerificationURI == "" {
		return nil, errors.New("enroll: Store, Sealer, Minter and VerificationURI are required")
	}
	return &Service{cfg: cfg}, nil
}

type payload struct {
	Hostname string `json:"hostname"`
	Credentials
}

// DeviceAuthorization is RFC 8628 §3.1, with the machine's hostname as an
// extension parameter: the approver is shown which machine they are approving.
func (s *Service) DeviceAuthorization(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	hostname := r.PostFormValue("hostname")
	if !hostnameRe.MatchString(hostname) {
		oauthError(w, http.StatusBadRequest, "invalid_request", ErrBadHostname.Error())
		return
	}
	deviceCode, userCode, err := s.start(r.Context(), hostname)
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error", "could not start enrollment")
		return
	}
	verify := s.cfg.VerificationURI
	writeJSON(w, http.StatusOK, deviceAuthorization{
		DeviceCode:              deviceCode,
		UserCode:                userCode,
		VerificationURI:         verify,
		VerificationURIComplete: verify + "?code=" + url.QueryEscape(userCode),
		ExpiresIn:               int(TTL.Seconds()),
		Interval:                pollInterval,
	})
}

// deviceAuthorization is RFC 8628 §3.2's response.
type deviceAuthorization struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// Token is RFC 8628 §3.4. Success carries client credentials, not tokens: the
// machine then signs in with them like any confidential client.
func (s *Service) Token(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if r.PostFormValue("grant_type") != GrantType {
		oauthError(w, http.StatusBadRequest, "unsupported_grant_type", "")
		return
	}
	sealed, state, err := s.cfg.Store.Claim(r.Context(), hashCode(r.PostFormValue("device_code")))
	if err != nil {
		oauthError(w, http.StatusInternalServerError, "server_error", "could not read enrollment")
		return
	}
	switch state {
	case Pending:
		oauthError(w, http.StatusBadRequest, "authorization_pending", "")
	case Claimed:
		p, err := s.open(sealed)
		if err != nil {
			oauthError(w, http.StatusInternalServerError, "server_error", "could not read enrollment")
			return
		}
		writeJSON(w, http.StatusOK, p.Credentials)
	default:
		oauthError(w, http.StatusBadRequest, "expired_token", "")
	}
}

// Pending returns the hostname awaiting approval under userCode.
func (s *Service) Pending(ctx context.Context, userCode string) (string, error) {
	sealed, found, err := s.cfg.Store.Pending(ctx, normalize(userCode))
	if err != nil {
		return "", err
	}
	if !found {
		return "", ErrNotFound
	}
	p, err := s.open(sealed)
	return p.Hostname, err
}

// Approve mints credentials for orgID and hands them to the waiting machine.
// The caller must already have decided the approver may act for orgID.
func (s *Service) Approve(ctx context.Context, userCode, orgID string) (clientID, hostname string, err error) {
	userCode = normalize(userCode)
	if hostname, err = s.Pending(ctx, userCode); err != nil {
		return "", "", err
	}
	creds, err := s.cfg.Minter.Mint(ctx, orgID, hostname)
	if err != nil {
		return "", "", err
	}
	clientID = creds.ClientID
	sealed, err := s.seal(payload{Hostname: hostname, Credentials: creds})
	ok := false
	if err == nil {
		ok, err = s.cfg.Store.Approve(ctx, userCode, orgID, sealed)
	}
	if err != nil || !ok {
		// Lost a race with expiry or a second approver: nobody will ever collect
		// this secret, so the client must not outlive the request.
		if !ok && err == nil {
			err = ErrNotFound
		}
		return "", "", errors.Join(err, s.cfg.Minter.Revoke(ctx, clientID))
	}
	return clientID, hostname, nil
}

func (s *Service) start(ctx context.Context, hostname string) (deviceCode, userCode string, err error) {
	sealed, err := s.seal(payload{Hostname: hostname})
	if err != nil {
		return "", "", err
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	deviceCode = base64.RawURLEncoding.EncodeToString(b)
	if userCode, err = newUserCode(); err != nil {
		return "", "", err
	}
	err = s.cfg.Store.Insert(ctx, Row{
		ID: hashCode(deviceCode), UserCode: userCode, Sealed: sealed, ExpiresAt: time.Now().Add(TTL),
	})
	return deviceCode, userCode, err
}

func (s *Service) seal(p payload) ([]byte, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	return s.cfg.Sealer.Seal(b)
}

func (s *Service) open(sealed []byte) (payload, error) {
	var p payload
	b, err := s.cfg.Sealer.Open(sealed)
	if err != nil {
		return p, fmt.Errorf("enroll: open: %w", err)
	}
	return p, json.Unmarshal(b, &p)
}

func hashCode(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// normalize accepts a code typed in lower case.
func normalize(userCode string) string { return strings.ToUpper(strings.TrimSpace(userCode)) }

// newUserCode returns XXXX-XXXX. 20^8 codes against a 10-minute window and an
// approver who must be signed in make guessing pointless.
func newUserCode() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	out := make([]byte, 0, 9)
	for i, v := range b {
		if i == 4 {
			out = append(out, '-')
		}
		// ponytail: modulo bias over 256/20 is ~2%, irrelevant for a 10-minute code.
		out = append(out, userCodeAlphabet[int(v)%len(userCodeAlphabet)])
	}
	return string(out), nil
}

type oauthErrorBody struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
}

func oauthError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, oauthErrorBody{Error: code, ErrorDescription: desc})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
