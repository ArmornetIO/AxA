// Package clientstest holds in-memory stand-ins for the client registry and
// the workload store. They refuse what the SQL refuses, so a test can trust
// its refusals.
package clientstest

import (
	"context"
	"fmt"
	"github.com/ArmornetIO/axa/clients"
	"slices"
	"strings"
	"sync"
	"time"
)

// MemRegistry is a clients.Registry held in memory.
type MemRegistry struct {
	mu   sync.Mutex
	rows map[string][2]string // client id → org, issuer
}

func NewRegistry() *MemRegistry { return &MemRegistry{rows: map[string][2]string{}} }

func (r *MemRegistry) Record(_ context.Context, clientID, orgID, issuedBy string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rows[clientID] = [2]string{orgID, issuedBy}
	return nil
}

func (r *MemRegistry) InOrg(_ context.Context, clientID, orgID string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	row, ok := r.rows[clientID]
	return ok && row[0] == orgID, nil
}

func (r *MemRegistry) Issuers(_ context.Context, orgID string) (map[string]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]string{}
	for id, row := range r.rows {
		if row[0] == orgID {
			out[id] = row[1]
		}
	}
	return out, nil
}

func (r *MemRegistry) Forget(_ context.Context, clientID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.rows, clientID)
	return nil
}

// MemWorkloads is a clients.WorkloadStore held in memory. It refuses what the SQL
// store refuses (connector ownership, the unique
// pair, a cap under one second) and scopes by org the way the SQL does.
type MemWorkloads struct {
	mu         sync.Mutex
	connectors map[string]memConnector
	bindings   []clients.WorkloadBinding
	secretOff  map[string]string // client_id → org_id
	ttls       map[string]time.Duration
	seq        int
}

type memConnector struct{ orgID, typ string }

func NewWorkloads() *MemWorkloads {
	return &MemWorkloads{
		connectors: map[string]memConnector{},
		secretOff:  map[string]string{},
		ttls:       map[string]time.Duration{},
	}
}

// SeedConnector stands in for the broker's connectors table; orgID "" is a global
// connector.
func (m *MemWorkloads) SeedConnector(id, orgID, typ string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.connectors[id] = memConnector{orgID: orgID, typ: typ}
}

func (m *MemWorkloads) ListBindings(_ context.Context, orgID, clientID string) ([]clients.WorkloadBinding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []clients.WorkloadBinding{}
	for _, b := range m.bindings {
		if b.OrgID == orgID && b.ClientID == clientID {
			out = append(out, b)
		}
	}
	return out, nil
}

func (m *MemWorkloads) CreateBinding(_ context.Context, b clients.WorkloadBinding) (clients.WorkloadBinding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.connectors[b.ConnectorID]
	if !ok || c.orgID == "" || c.orgID != b.OrgID || c.typ != "oidc" || !strings.HasPrefix(b.ClientID, "agent:"+b.OrgID+":") {
		return clients.WorkloadBinding{}, clients.ErrConnectorNotOwned
	}
	for _, x := range m.bindings {
		if x.ConnectorID == b.ConnectorID && x.Subject == b.Subject {
			return clients.WorkloadBinding{}, clients.ErrWorkloadBindingExists
		}
	}
	m.seq++
	b.ID = fmt.Sprintf("00000000-0000-0000-0000-%012d", m.seq)
	b.CreatedAt = time.Now()
	m.bindings = append(m.bindings, b)
	return b, nil
}

func (m *MemWorkloads) DeleteBinding(_ context.Context, orgID, clientID, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := slices.IndexFunc(m.bindings, func(b clients.WorkloadBinding) bool {
		return b.ID == id && b.ClientID == clientID && b.OrgID == orgID
	})
	if i < 0 {
		return clients.ErrWorkloadBindingNotFound
	}
	m.bindings = slices.Delete(m.bindings, i, i+1)
	return nil
}

func (m *MemWorkloads) Binding(_ context.Context, connectorID, subject string) (clients.WorkloadBinding, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, b := range m.bindings {
		if b.ConnectorID == connectorID && b.Subject == subject {
			return b, nil
		}
	}
	return clients.WorkloadBinding{}, clients.ErrWorkloadBindingNotFound
}

func (m *MemWorkloads) SetSecretSignIn(_ context.Context, orgID, clientID, _ string, on bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	org, off := m.secretOff[clientID]
	switch {
	case on && off && org == orgID:
		delete(m.secretOff, clientID)
	case !on && !off:
		m.secretOff[clientID] = orgID
	}
	return nil
}

func (m *MemWorkloads) SecretSignIn(_ context.Context, orgID, clientID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	org, off := m.secretOff[clientID]
	return !off || org != orgID, nil
}

func (m *MemWorkloads) TokenTTL(_ context.Context, orgID string) (time.Duration, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ttls[orgID], nil
}

func (m *MemWorkloads) SetTokenTTL(_ context.Context, orgID, _ string, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ttl <= 0 {
		delete(m.ttls, orgID)
		return nil
	}
	secs := ttl / time.Second
	if secs == 0 {
		return fmt.Errorf("clients: workload_token_ttl_seconds %d violates CHECK (> 0)", secs)
	}
	m.ttls[orgID] = secs * time.Second
	return nil
}

var (
	_ clients.Registry      = (*MemRegistry)(nil)
	_ clients.WorkloadStore = (*MemWorkloads)(nil)
)
