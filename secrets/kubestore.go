package secrets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// KubeStoreConfig reads Kubernetes Secrets in one namespace, the store host's
// own. That namespace is meant to be the only one in the cluster holding
// values: every other workload asks the host, which checks a grant and records
// the read, instead of mounting a Secret.
type KubeStoreConfig struct {
	// Server is the API server, e.g. https://kubernetes.default.svc.
	Server string
	// TokenPath is the host's own service account token, re-read per call
	// because the kubelet rotates it.
	TokenPath string
	// CAPath is the API server's CA bundle.
	CAPath string
	// Namespace is the only namespace read. A location cannot name another.
	Namespace string
	// Client is optional; nil builds one pinned to CAPath.
	Client *http.Client
}

// ErrKubeNotReadable is permanent: the Secret or key is missing, or the host
// may not read it. Retrying will not help.
var ErrKubeNotReadable = errors.New("secrets: kube secret not readable")

// A Secret name (DNS subdomain) and a data key.
var kubeLocationRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?/[-._a-zA-Z0-9]{1,253}$`)

// ValidKubeLocation reports whether loc is "<secret>/<key>". Hosts check it
// when config is loaded, so a typo fails there and not as a refused read.
func ValidKubeLocation(loc string) bool { return kubeLocationRE.MatchString(loc) }

// A Secret is at most 1 MiB; base64 and the object around it add the rest.
const maxSecretObject = 2 << 20

type kubeStore struct {
	base      string
	tokenPath string
	client    *http.Client
}

func NewKubeStore(cfg KubeStoreConfig) (Store, error) {
	u, err := url.Parse(cfg.Server)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("secrets: kube server %q: want an https URL", cfg.Server)
	}
	if cfg.TokenPath == "" {
		return nil, errors.New("secrets: kube TokenPath is required")
	}
	if cfg.Namespace == "" {
		return nil, errors.New("secrets: kube Namespace is required")
	}
	client := cfg.Client
	if client == nil {
		if client, err = pinnedClient(cfg.CAPath); err != nil {
			return nil, err
		}
	}
	return &kubeStore{
		base:      strings.TrimSuffix(cfg.Server, "/") + "/api/v1/namespaces/" + url.PathEscape(cfg.Namespace) + "/secrets/",
		tokenPath: cfg.TokenPath,
		client:    client,
	}, nil
}

func (s *kubeStore) Read(ctx context.Context, location string) ([]byte, error) {
	if !ValidKubeLocation(location) {
		return nil, fmt.Errorf("%w: location is not <secret>/<key>", ErrKubeNotReadable)
	}
	name, key, _ := strings.Cut(location, "/")
	token, err := ownToken(s.tokenPath)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.base+name, nil)
	if err != nil {
		return nil, fmt.Errorf("secrets: kube read: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: kube read: %w", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	// Only the status is kept: the API server's message can quote the request.
	switch {
	case resp.StatusCode == http.StatusNotFound, resp.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("%w (status %d)", ErrKubeNotReadable, resp.StatusCode)
	case resp.StatusCode/100 != 2:
		return nil, fmt.Errorf("%w: kube read: status %d", ErrUnavailable, resp.StatusCode)
	}
	var obj struct {
		Data map[string][]byte `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxSecretObject)).Decode(&obj); err != nil {
		return nil, fmt.Errorf("%w: kube read: decode: %w", ErrUnavailable, err)
	}
	v, ok := obj.Data[key]
	if !ok {
		return nil, fmt.Errorf("%w: no such key", ErrKubeNotReadable)
	}
	return v, nil
}

// ownToken is the host's service account token, which the kubelet rotates.
func ownToken(path string) (string, error) {
	b, err := os.ReadFile(path) // #nosec G304 G703 -- the kubelet-mounted service-account token path from config
	if err != nil {
		return "", fmt.Errorf("%w: own service account token: %w", ErrUnavailable, err)
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", fmt.Errorf("%w: own service account token %s is empty", ErrUnavailable, path)
	}
	return t, nil
}

// partialMetadata asks the API server for object metadata only. The same
// RBAC verb that lists Secrets would return every value, so the store never
// asks for the full objects: values never reach this process.
const partialMetadata = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"

// kubeListPage is the page size; the API server's continue token walks the rest.
const kubeListPage = 500

// List returns the namespace's Secrets as metadata: labels, plus annotations
// prefixed armornet- (other annotations often hold free text), the creation
// time, and the newest managed-fields time as the last change.
func (s *kubeStore) List(ctx context.Context) ([]Entry, error) {
	var out []Entry
	cont := ""
	for {
		page, next, err := s.listPage(ctx, cont)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if next == "" {
			return out, nil
		}
		cont = next
	}
}

func (s *kubeStore) listPage(ctx context.Context, cont string) ([]Entry, string, error) {
	token, err := ownToken(s.tokenPath)
	if err != nil {
		return nil, "", err
	}
	q := url.Values{"limit": {fmt.Sprint(kubeListPage)}}
	if cont != "" {
		q.Set("continue", cont)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(s.base, "/")+"?"+q.Encode(), nil)
	if err != nil {
		return nil, "", fmt.Errorf("secrets: kube list: %w", err)
	}
	req.Header.Set("Accept", partialMetadata)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("%w: kube list: %w", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusForbidden:
		return nil, "", ErrListDenied
	case resp.StatusCode == http.StatusNotFound:
		return nil, "", fmt.Errorf("%w (status %d)", ErrKubeNotReadable, resp.StatusCode)
	case resp.StatusCode/100 != 2:
		return nil, "", fmt.Errorf("%w: kube list: status %d", ErrUnavailable, resp.StatusCode)
	}
	var list struct {
		Metadata struct {
			Continue string `json:"continue"`
		} `json:"metadata"`
		Items []struct {
			Metadata struct {
				Name              string            `json:"name"`
				Labels            map[string]string `json:"labels"`
				Annotations       map[string]string `json:"annotations"`
				CreationTimestamp time.Time         `json:"creationTimestamp"`
				ManagedFields     []struct {
					Time time.Time `json:"time"`
				} `json:"managedFields"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxSecretObject)).Decode(&list); err != nil {
		return nil, "", fmt.Errorf("%w: kube list: decode: %w", ErrUnavailable, err)
	}
	out := make([]Entry, 0, len(list.Items))
	for _, it := range list.Items {
		m := it.Metadata
		e := Entry{Location: m.Name, Created: m.CreationTimestamp, Changed: m.CreationTimestamp}
		for _, f := range m.ManagedFields {
			if f.Time.After(e.Changed) {
				e.Changed = f.Time
			}
		}
		e.Tags = kubeTags(m.Labels, m.Annotations)
		out = append(out, e)
	}
	return out, list.Metadata.Continue, nil
}

// kubeTags keeps every label and only the armornet- annotations.
func kubeTags(labels, annotations map[string]string) map[string]string {
	tags := make(map[string]string, len(labels))
	for k, v := range labels {
		tags[k] = v
	}
	for k, v := range annotations {
		if strings.HasPrefix(k, "armornet-") {
			tags[k] = v
		}
	}
	if len(tags) == 0 {
		return nil
	}
	return tags
}
