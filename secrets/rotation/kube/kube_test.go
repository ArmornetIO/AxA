package kube

import (
	"context"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
)

func newClient(objs ...runtime.Object) *Client {
	cs := fake.NewSimpleClientset(objs...)
	return &Client{Core: cs.CoreV1(), Apps: cs.AppsV1()}
}

func TestPodsStartedBeforeFindsOnlyOldReadersOfTheSecret(t *testing.T) {
	ctx := context.Background()
	promote := time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC)
	before := metav1.NewTime(promote.Add(-time.Hour))
	after := metav1.NewTime(promote.Add(time.Minute))
	envReader := corev1.PodSpec{Containers: []corev1.Container{{Env: []corev1.EnvVar{{
		Name:      "DATABASE_URL",
		ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "postgres-url"}, Key: "url"}},
	}}}}}
	fromReader := corev1.PodSpec{Containers: []corev1.Container{{EnvFrom: []corev1.EnvFromSource{{
		SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "postgres-url"}},
	}}}}}
	pod := func(name string, spec corev1.PodSpec, start metav1.Time) *corev1.Pod {
		return &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "shop"},
			Spec:       spec,
			Status:     corev1.PodStatus{Phase: corev1.PodRunning, StartTime: &start},
		}
	}
	notStarted := pod("not-started", envReader, before)
	notStarted.Status = corev1.PodStatus{Phase: corev1.PodPending}
	c := newClient(
		pod("old-env", envReader, before),
		pod("old-envfrom", fromReader, before),
		pod("new", envReader, after),
		// Start times have one-second resolution: a pod in promote's own second
		// may have started before it, so it counts.
		pod("same-second", envReader, metav1.NewTime(promote)),
		notStarted,
		pod("unrelated", corev1.PodSpec{Containers: []corev1.Container{{}}}, before),
	)
	got, err := c.PodsStartedBefore(ctx, "shop", "postgres-url", promote.Add(400*time.Millisecond))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0] != "old-env" || got[1] != "old-envfrom" || got[2] != "same-second" {
		t.Fatalf("got %v, want the pods that may have started before promote and read the Secret", got)
	}
}

func TestRestartStampsTheTemplateAndWaitSeesTheRollout(t *testing.T) {
	ctx := context.Background()
	one := int32(1)
	c := newClient(&appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "api", Namespace: "shop", Generation: 1},
		Spec:       appsv1.DeploymentSpec{Replicas: &one},
		Status:     appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 1, UpdatedReplicas: 1, AvailableReplicas: 1},
	})
	at := time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC)
	if err := c.RestartDeployment(ctx, "shop", "api", at); err != nil {
		t.Fatal(err)
	}
	d, _ := c.Apps.Deployments("shop").Get(ctx, "api", metav1.GetOptions{})
	if got := d.Spec.Template.Annotations["kubectl.kubernetes.io/restartedAt"]; got != "2026-10-28T12:00:00Z" {
		t.Fatalf("restartedAt = %q", got)
	}
	if err := c.WaitRollout(ctx, "shop", "api", time.Second, 10*time.Millisecond); err != nil {
		t.Fatalf("a rolled-out deployment: %v", err)
	}
}
