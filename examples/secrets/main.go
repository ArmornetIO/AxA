// secrets serves one Google Secret Manager secret over HTTP to the one caller
// granted it: axa/secrets' Broker and its gcp Store, with the smallest
// handler in front.
package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/ArmornetIO/axa/secrets"
	"github.com/ArmornetIO/axa/secrets/google/gcp"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx); err != nil {
		slog.Error("secrets example", "err", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	location := os.Getenv("SECRET_LOCATION")
	if !gcp.ValidLocation(location) {
		return fmt.Errorf("SECRET_LOCATION %q: want projects/P/secrets/S/versions/V", location)
	}
	name := env("SECRET_NAME", "db-password")
	if !secrets.ValidName(name) {
		return fmt.Errorf("SECRET_NAME %q: want lowercase letters, digits and hyphens", name)
	}
	subject := env("GRANT_SUBJECT", "ns/default/sa/app")

	// Application Default Credentials: your gcloud login locally, the pod's
	// Workload Identity on GKE. No key is configured.
	store, err := gcp.New(ctx, gcp.Config{})
	if err != nil {
		return err
	}
	verifier, err := newVerifier(subject)
	if err != nil {
		return err
	}
	grants, err := newGrants(subject, name)
	if err != nil {
		return err
	}
	broker, err := secrets.New(secrets.Config{
		Stores:   map[string]secrets.Store{"gcp": store},
		Mappings: map[string]secrets.Mapping{name: {Store: "gcp", Location: location}},
		Grants:   grants,
		Recorder: logRecorder{slog.New(slog.NewJSONHandler(os.Stderr, nil))},
	})
	if err != nil {
		return err
	}

	addr := env("ADDR", "127.0.0.1:8082")
	srv := &http.Server{Addr: addr, Handler: newHandler(broker, verifier), ReadHeaderTimeout: 10 * time.Second}
	go func() { // #nosec G118 -- example program: the goroutine lives for the process
		<-ctx.Done()
		_ = srv.Shutdown(context.Background())
	}()
	slog.Info("serving", "addr", addr, "secret", name, "granted_to", subject)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// newGrants is the one grant in this process, or with POLICY_URL set, a policy
// service asked on every read (secrets.DecideHandler is its other half).
func newGrants(subject, name string) (secrets.Grants, error) {
	if u := os.Getenv("POLICY_URL"); u != "" {
		return secrets.NewRemoteGrants(secrets.RemoteConfig{URL: u, TokenFile: os.Getenv("POLICY_TOKEN_FILE")})
	}
	return secrets.NewGrantTable(secrets.Grant{Subject: subject, Secret: name}), nil
}

// newVerifier proves callers by Kubernetes TokenReview inside a pod, or by one
// fixed token on a laptop, where there is no cluster to ask.
func newVerifier(subject string) (secrets.Verifier, error) {
	if aud := os.Getenv("KUBE_AUDIENCE"); aud != "" {
		return secrets.NewKubeVerifier(secrets.KubeConfig{ // #nosec G101 -- the service-account token's path, not its value
			Server:    "https://kubernetes.default.svc",
			TokenPath: "/var/run/secrets/kubernetes.io/serviceaccount/token",
			CAPath:    "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt",
			Audience:  aud,
		})
	}
	tok := os.Getenv("DEV_TOKEN")
	if tok == "" {
		return nil, errors.New("set KUBE_AUDIENCE in a pod, or DEV_TOKEN to try it locally")
	}
	return devVerifier{token: tok, caller: secrets.Caller{Kind: secrets.Workload, Subject: subject}}, nil
}

// devVerifier accepts one token as one caller. It is the Verifier seam at its
// smallest, for a laptop only: anyone holding the token is that caller.
type devVerifier struct {
	token  string
	caller secrets.Caller
}

func (v devVerifier) Verify(_ context.Context, token string) (secrets.Caller, error) {
	if subtle.ConstantTimeCompare([]byte(token), []byte(v.token)) != 1 {
		return secrets.Caller{}, errors.New("unknown token")
	}
	return v.caller, nil
}

// newHandler answers GET /secrets/{name}. A missing grant and a missing secret
// get the same 403, so a caller cannot learn which names exist.
func newHandler(b *secrets.Broker, v secrets.Verifier) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /secrets/{name}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		name := r.PathValue("name")
		if !secrets.ValidName(name) {
			http.Error(w, "malformed request", http.StatusBadRequest)
			return
		}
		token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		caller, err := v.Verify(r.Context(), token)
		switch {
		case errors.Is(err, secrets.ErrUnavailable):
			http.Error(w, "unavailable, retry later", http.StatusServiceUnavailable)
			return
		case err != nil:
			// Recorded too, so every refusal is in the one record.
			b.RecordRefusal(r.Context(), secrets.Caller{}, name, secrets.ReasonBadCredential)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		val, err := b.Get(r.Context(), caller, name)
		switch {
		case errors.Is(err, secrets.ErrRefused):
			http.Error(w, "refused", http.StatusForbidden)
		case err != nil:
			w.Header().Set("Retry-After", "5")
			http.Error(w, "unavailable, retry later", http.StatusServiceUnavailable)
		default:
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(val.Bytes)
		}
	})
	return mux
}

// logRecorder writes each access record as one JSON line. A Record never
// holds a value, so neither does the line.
type logRecorder struct{ log *slog.Logger }

func (l logRecorder) Record(ctx context.Context, r secrets.Record) error {
	l.log.InfoContext(ctx, "secret access",
		"id", r.ID, "caller", r.Caller.Subject, "secret", r.Secret,
		"outcome", r.Outcome, "reason", r.Reason, "at", r.At)
	return nil
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
