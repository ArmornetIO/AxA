package dex

import (
	"net/http"
	"strings"
	"sync"

	"github.com/ArmornetIO/axa"
	dexserver "github.com/ArmornetIO/axa/internal/dex/server"
	"github.com/ArmornetIO/axa/internal/dex/server/signer"
	dexstorage "github.com/ArmornetIO/axa/internal/dex/storage"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

// broker exists from New so it can be wired early; until Start it 503s and its
// stores fail ErrNotStarted. Work needing a live store is a StartupSeeder.
type broker struct {
	mu         sync.RWMutex
	handler    http.Handler // set by initialise(); nil until then
	dexSrv     *dexserver.Server
	stor       dexstorage.Storage
	connectors *connectorStore
	clients    *clientStore
	// wrap, set from New before Start, applies the device gate and the
	// workload exchange, each when configured.
	wrap func(http.Handler) http.Handler
	// workload is the exchange inside wrap; it can only verify and mint once
	// initialise hands it the live connectors and Dex's signer.
	workload *workloadExchange
}

func newBrokerShell() *broker { return &broker{} }

// chain applies wraps outermost first; nil when there are none.
func chain(wraps ...func(http.Handler) http.Handler) func(http.Handler) http.Handler {
	if len(wraps) == 0 {
		return nil
	}
	return func(h http.Handler) http.Handler {
		for i := len(wraps) - 1; i >= 0; i-- {
			h = wraps[i](h)
		}
		return h
	}
}

// initialise wires the live Dex server into the broker shell. Called by
// Server.Start() after storage and the Dex server are confirmed healthy. sig is
// the signer Dex was given, so a token the broker mints itself verifies against
// Dex's JWKS.
func (b *broker) initialise(srv *dexserver.Server, stor dexstorage.Storage, secrets SecretResolver, sig signer.Signer) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.dexSrv = srv
	b.stor = stor
	b.connectors = &connectorStore{storage: stor, secrets: secrets}
	b.clients = &clientStore{storage: stor}
	if b.workload != nil {
		v := newUpstreamVerifier(b.connectors, strings.HasPrefix(b.workload.issuer, "https://"))
		v.rec = b.workload.rec // without this the production verifier records nothing
		b.workload.verify = v.Verify
		b.workload.signer = sig
	}
	var h http.Handler = srv
	if b.wrap != nil {
		h = b.wrap(h)
	}
	b.handler = otelhttp.NewHandler(h, "dex")
}

// Handler mounts as r.Any("/dex/*path", gin.WrapH(broker.Handler())).
func (b *broker) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.RLock()
		h := b.handler
		b.mu.RUnlock()
		if h == nil {
			http.Error(w, "identity broker starting", http.StatusServiceUnavailable)
			return
		}
		h.ServeHTTP(w, r)
	})
}

// Connectors returns the ConnectorStore backed by Dex's K8s CRD storage.
func (b *broker) Connectors() axa.ConnectorStore {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.connectors
}

// Clients returns the ClientStore backed by Dex's K8s CRD storage.
func (b *broker) Clients() axa.ClientStore {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.clients
}

// ready reports whether initialise() has completed. Unexported — health
// checks go through Server.Health(), not through the Broker interface.
func (b *broker) ready() bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.handler != nil
}

var _ axa.Broker = (*broker)(nil)
