// Package kube is what a rotation kind needs from Kubernetes: read and update
// the Secrets a value lives in, restart the Deployments that read it, and find
// the pods still holding an old value.
//
// It is a nested module because client-go is a large dependency closure that
// the rotation core, which is standard library only, must not pull in.
//
// It uses the typed core and apps clients rather than the full clientset, which
// would link every API group's client into the binary.
package kube

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	typedapps "k8s.io/client-go/kubernetes/typed/apps/v1"
	typedcore "k8s.io/client-go/kubernetes/typed/core/v1"
	k8srest "k8s.io/client-go/rest"
	"k8s.io/client-go/util/retry"
)

// Client reaches the cluster's Secrets, Deployments and Pods.
type Client struct {
	Core typedcore.CoreV1Interface
	Apps typedapps.AppsV1Interface
}

// NewInCluster builds a Client from the pod's service account.
func NewInCluster() (*Client, error) {
	cfg, err := k8srest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("kube: in-cluster config: %w", err)
	}
	core, err := typedcore.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("kube: core client: %w", err)
	}
	apps, err := typedapps.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("kube: apps client: %w", err)
	}
	return &Client{Core: core, Apps: apps}, nil
}

// Lazy returns a getter that builds the in-cluster Client on first call and
// reuses it, so a component holding one can be created off-cluster (in tests,
// say) without touching anything.
func Lazy() func() (*Client, error) {
	var (
		once   sync.Once
		client *Client
		err    error
	)
	return func() (*Client, error) {
		once.Do(func() { client, err = NewInCluster() })
		return client, err
	}
}

// GetSecret reads a Secret.
func (c *Client) GetSecret(ctx context.Context, namespace, name string) (*corev1.Secret, error) {
	return c.Core.Secrets(namespace).Get(ctx, name, metav1.GetOptions{})
}

// UpdateSecret reads a Secret, lets fn change it, and writes it back, retrying
// when someone else wrote it in between. fn may run more than once.
//
// Secrets are never created here: a rotation changes a Secret that exists, so
// the caller's Role needs no create.
func (c *Client) UpdateSecret(ctx context.Context, namespace, name string, fn func(*corev1.Secret) error) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		s, err := c.GetSecret(ctx, namespace, name)
		if err != nil {
			return err
		}
		if s.Data == nil {
			s.Data = map[string][]byte{}
		}
		if s.Annotations == nil {
			s.Annotations = map[string]string{}
		}
		if err := fn(s); err != nil {
			return err
		}
		_, err = c.Core.Secrets(namespace).Update(ctx, s, metav1.UpdateOptions{})
		return err
	})
}

// RestartDeployment rolls a Deployment the way `kubectl rollout restart` does,
// by stamping its pod template. A GitOps controller's self-heal leaves it: the
// annotation is in neither the rendered manifest nor the last-applied config
// its diff compares against.
func (c *Client) RestartDeployment(ctx context.Context, namespace, name string, at time.Time) error {
	patch := fmt.Sprintf(`{"spec":{"template":{"metadata":{"annotations":{"kubectl.kubernetes.io/restartedAt":%q}}}}}`,
		at.UTC().Format(time.RFC3339))
	_, err := c.Apps.Deployments(namespace).Patch(ctx, name, types.StrategicMergePatchType, []byte(patch), metav1.PatchOptions{})
	return err
}

// ErrRolloutTimeout is returned when a Deployment does not finish rolling in time.
var ErrRolloutTimeout = errors.New("kube: rollout did not finish in time")

// WaitRollout waits until every replica of a Deployment runs its current
// template and is available.
func (c *Client) WaitRollout(ctx context.Context, namespace, name string, timeout, every time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		d, err := c.Apps.Deployments(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			if ctx.Err() != nil {
				return ErrRolloutTimeout
			}
			return err
		}
		if rolledOut(d) {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: %s/%s", ErrRolloutTimeout, namespace, name)
		case <-time.After(every):
		}
	}
}

func rolledOut(d *appsv1.Deployment) bool {
	want := int32(1)
	if d.Spec.Replicas != nil {
		want = *d.Spec.Replicas
	}
	s := d.Status
	return s.ObservedGeneration >= d.Generation &&
		s.UpdatedReplicas == want && s.Replicas == want && s.AvailableReplicas == want
}

// PodsStartedBefore names the running pods in namespace that read Secret name
// (through env, envFrom or a volume) and started before t. Such a pod still
// holds whatever value it read at start, whether or not its connections are
// idle right now, so a rotation must not retire the old value while one exists.
func (c *Client) PodsStartedBefore(ctx context.Context, namespace, name string, t time.Time) ([]string, error) {
	pods, err := c.Core.Pods(namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	var out []string
	for i := range pods.Items {
		p := &pods.Items[i]
		if p.Status.Phase != corev1.PodRunning && p.Status.Phase != corev1.PodPending {
			continue
		}
		// No start time yet means no container has read its environment: it
		// will read whatever the Secret holds when it does. A start time has
		// one-second resolution, so a pod started in t's own second is counted
		// as before it: refusing a retire is recoverable, retiring under a pod
		// is not.
		if p.Status.StartTime == nil || p.Status.StartTime.Time.After(t.Truncate(time.Second)) {
			continue
		}
		if readsSecret(&p.Spec, name) {
			out = append(out, p.Name)
		}
	}
	return out, nil
}

func readsSecret(spec *corev1.PodSpec, name string) bool {
	for _, v := range spec.Volumes {
		if v.Secret != nil && v.Secret.SecretName == name {
			return true
		}
	}
	containers := append(append([]corev1.Container{}, spec.InitContainers...), spec.Containers...)
	for _, c := range containers {
		for _, e := range c.Env {
			if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil && e.ValueFrom.SecretKeyRef.Name == name {
				return true
			}
		}
		for _, e := range c.EnvFrom {
			if e.SecretRef != nil && e.SecretRef.Name == name {
				return true
			}
		}
	}
	return false
}
