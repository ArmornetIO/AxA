package pgroles

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"crypto/pbkdf2"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/ArmornetIO/axa/secrets/rotation"
	"github.com/ArmornetIO/axa/secrets/rotation/kube"
)

// pgFake is just enough of Postgres for the kind: it records every statement,
// tracks which roles exist and which may log in with which verifier, and
// answers the few queries the kind asks.
type pgFake struct {
	mu        sync.Mutex
	stmts     []string
	roles     map[string]bool   // role -> exists
	verifiers map[string]string // role -> SCRAM verifier, "" when disabled
	sessions  map[string]int64
}

func newPGFake(owner string) *pgFake {
	return &pgFake{roles: map[string]bool{owner: true}, verifiers: map[string]string{}, sessions: map[string]int64{}}
}

func (f *pgFake) Open(dsn string) (driver.Conn, error) {
	u, _ := url.Parse(dsn)
	return &pgConn{f: f, user: u.User.Username()}, nil
}

type pgConn struct {
	f    *pgFake
	user string
}

func (c *pgConn) Prepare(q string) (driver.Stmt, error) { return &pgStmt{c: c, q: q}, nil }
func (c *pgConn) Close() error                          { return nil }
func (c *pgConn) Begin() (driver.Tx, error)             { return nil, errors.New("no tx") }

type pgStmt struct {
	c *pgConn
	q string
}

func (s *pgStmt) Close() error  { return nil }
func (s *pgStmt) NumInput() int { return -1 }

func (s *pgStmt) Exec(args []driver.Value) (driver.Result, error) {
	f := s.c.f
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stmts = append(f.stmts, s.q)
	switch {
	case strings.HasPrefix(s.q, "CREATE ROLE "):
		f.roles[unquote(strings.Fields(s.q)[2])] = true
	case strings.Contains(s.q, " WITH LOGIN PASSWORD "):
		role := unquote(strings.Fields(s.q)[2])
		f.verifiers[role] = strings.Trim(s.q[strings.Index(s.q, "PASSWORD ")+9:], "'")
	case strings.HasSuffix(s.q, " WITH NOLOGIN PASSWORD NULL"):
		f.verifiers[unquote(strings.Fields(s.q)[2])] = ""
	}
	return driver.RowsAffected(1), nil
}

func (s *pgStmt) Query(args []driver.Value) (driver.Rows, error) {
	f := s.c.f
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stmts = append(f.stmts, s.q)
	switch {
	case strings.Contains(s.q, "FROM pg_roles"):
		return &pgRows{cols: []string{"exists"}, vals: [][]driver.Value{{f.roles[args[0].(string)]}}}, nil
	case strings.Contains(s.q, "session_user"):
		return &pgRows{cols: []string{"session_user", "current_user"}, vals: [][]driver.Value{{s.c.user, "shop"}}}, nil
	case strings.Contains(s.q, "pg_stat_activity"):
		return &pgRows{cols: []string{"count"}, vals: [][]driver.Value{{f.sessions[args[0].(string)]}}}, nil
	}
	return nil, fmt.Errorf("fake: unexpected query %q", s.q)
}

type pgRows struct {
	cols []string
	vals [][]driver.Value
	i    int
}

func (r *pgRows) Columns() []string { return r.cols }
func (r *pgRows) Close() error      { return nil }
func (r *pgRows) Next(dst []driver.Value) error {
	if r.i >= len(r.vals) {
		return io.EOF
	}
	copy(dst, r.vals[r.i])
	r.i++
	return nil
}

func unquote(s string) string { return strings.Trim(s, `"`) }

var registerOnce sync.Once
var current *pgFake

func init() {
	registerOnce.Do(func() { sql.Register("pgfake", proxyDriver{}) })
}

type proxyDriver struct{}

func (proxyDriver) Open(dsn string) (driver.Conn, error) { return current.Open(dsn) }

const (
	ns      = "shop"
	pgNS    = "postgres"
	adminPw = "REPLACE_ME" // the live placeholder: read as a password like any other
)

func fixture(t *testing.T, objs ...runtime.Object) (*Kind, *pgFake, *kube.Client, rotation.Declaration) {
	t.Helper()
	current = newPGFake("shop")
	one := int32(1)
	base := []runtime.Object{
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "postgres-url", Namespace: ns},
			Data: map[string][]byte{"url": []byte("postgres://shop:" + adminPw + "@db.example.com:5432/shop?sslmode=require")}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "postgres-credentials", Namespace: pgNS},
			Data: map[string][]byte{"POSTGRES_PASSWORD": []byte(adminPw)}},
		&appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Name: "shop", Namespace: ns, Generation: 1},
			Spec:       appsv1.DeploymentSpec{Replicas: &one},
			Status:     appsv1.DeploymentStatus{ObservedGeneration: 1, Replicas: 1, UpdatedReplicas: 1, AvailableReplicas: 1},
		},
	}
	cs := fake.NewSimpleClientset(append(base, objs...)...)
	client := &kube.Client{Core: cs.CoreV1(), Apps: cs.AppsV1()}
	k := New(func() (*kube.Client, error) { return client, nil }, time.Second, func(dsn string) (*sql.DB, error) { return sql.Open("pgfake", dsn) })
	k.poll = 10 * time.Millisecond
	d := rotation.Declaration{
		RunID: "run1", SecretID: "postgres-app", Kind: Name, Environment: "stage",
		Locations: []rotation.Location{
			{Role: "admin", Namespace: pgNS, Secret: "postgres-credentials", Keys: []string{"POSTGRES_PASSWORD"}},
			{Role: "url", Namespace: ns, Secret: "postgres-url", Keys: []string{"url"}},
		},
		Dependents: []rotation.Dependent{{Namespace: ns, Name: "shop"}},
		Database:   &rotation.Database{Host: "db.example.com", Name: "shop", Owner: "shop"},
	}
	return k, current, client, d
}

func urlSecret(t *testing.T, c *kube.Client) *corev1.Secret {
	t.Helper()
	s, err := c.GetSecret(context.Background(), ns, "postgres-url")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func passwordOf(t *testing.T, dsn []byte) (user, password string) {
	t.Helper()
	u, err := url.Parse(string(dsn))
	if err != nil {
		t.Fatal(err)
	}
	p, _ := u.User.Password()
	return u.User.Username(), p
}

func TestAFullRotationMovesTheApplicationOntoAFreshLogin(t *testing.T) {
	ctx := context.Background()
	k, pg, c, d := fixture(t)

	res, err := k.Act(ctx, rotation.Introduce, d)
	if err != nil {
		t.Fatal(err)
	}
	if !pg.roles["shop_blue"] || !pg.roles["shop_green"] {
		t.Fatal("the first rotation creates both logins")
	}
	user, pwd := passwordOf(t, urlSecret(t, c).Data["url.next"])
	if user != "shop_blue" || len(pwd) != 64 {
		t.Fatalf("pending login %s with a %d-char password", user, len(pwd))
	}
	// The owner's password is a person's choice: no hash of it leaves the agent.
	if res.Fingerprints.Next != rotation.Fingerprint(pwd) || res.Fingerprints.Previous != "" {
		t.Fatalf("fingerprints %+v", res.Fingerprints)
	}
	if g, _ := k.Gate(ctx, rotation.Introduce, d); !g.OK {
		t.Fatalf("introduce gate: %+v", g)
	}

	if _, err := k.Act(ctx, rotation.Promote, d); err != nil {
		t.Fatal(err)
	}
	s := urlSecret(t, c)
	if u, _ := passwordOf(t, s.Data["url"]); u != "shop_blue" {
		t.Fatalf("after promote the application uses %s", u)
	}
	if u, _ := passwordOf(t, s.Data["url.previous"]); u != "shop" {
		t.Fatalf("previous is %s", u)
	}
	dep, _ := c.Apps.Deployments(ns).Get(ctx, "shop", metav1.GetOptions{})
	if dep.Spec.Template.Annotations["kubectl.kubernetes.io/restartedAt"] == "" {
		t.Fatal("promote restarts every dependent")
	}
	if g, _ := k.Gate(ctx, rotation.Promote, d); !g.OK {
		t.Fatalf("promote gate: %+v", g)
	}

	if _, err := k.Act(ctx, rotation.Retire, d); err != nil {
		t.Fatal(err)
	}
	if _, ok := urlSecret(t, c).Data["url.previous"]; ok {
		t.Fatal("retire forgets the previous DSN")
	}
	if pg.verifiers["shop"] != "" {
		t.Fatal("the owner's admin password is never touched")
	}
	if g, _ := k.Gate(ctx, rotation.Retire, d); !g.OK {
		t.Fatalf("retire gate: %+v", g)
	}

	// The second rotation alternates onto green and disables blue.
	d.RunID = "run2"
	if _, err := k.Act(ctx, rotation.Introduce, d); err != nil {
		t.Fatal(err)
	}
	if u, _ := passwordOf(t, urlSecret(t, c).Data["url.next"]); u != "shop_green" {
		t.Fatalf("second rotation introduces %s, want green", u)
	}
	for _, p := range []rotation.Phase{rotation.Promote, rotation.Retire} {
		if _, err := k.Act(ctx, p, d); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
	}
	if pg.verifiers["shop_blue"] != "" {
		t.Fatal("blue's password is disabled once green is in use")
	}
}

func TestASecondRotationFingerprintsThePasswordTheFirstGenerated(t *testing.T) {
	ctx := context.Background()
	k, _, c, d := fixture(t)
	for _, p := range []rotation.Phase{rotation.Introduce, rotation.Promote, rotation.Retire} {
		if _, err := k.Act(ctx, p, d); err != nil {
			t.Fatal(err)
		}
	}
	_, bluePwd := passwordOf(t, urlSecret(t, c).Data["url"])
	d.RunID = "run2"
	res, err := k.Act(ctx, rotation.Introduce, d)
	if err != nil {
		t.Fatal(err)
	}
	if res.Fingerprints.Previous != rotation.Fingerprint(bluePwd) {
		t.Fatalf("previous fingerprint %q, want blue's", res.Fingerprints.Previous)
	}
}

func TestIntroduceRefusesToResetALoginAnUnfinishedRotationLeftInUse(t *testing.T) {
	ctx := context.Background()
	k, _, c, d := fixture(t)
	clock := time.Now()
	k.now = func() time.Time { clock = clock.Add(time.Minute); return clock }
	for _, p := range []rotation.Phase{rotation.Introduce, rotation.Promote, rotation.Retire} {
		if _, err := k.Act(ctx, p, d); err != nil {
			t.Fatal(err)
		}
	}
	// run2 moves the application from blue to green and is abandoned before
	// retire, while a pod started on blue is still running.
	started := metav1.NewTime(clock.Add(-time.Hour))
	if _, err := c.Core.Pods(ns).Create(ctx, &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "still-on-blue", Namespace: ns},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{EnvFrom: []corev1.EnvFromSource{{
			SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "postgres-url"}}}}}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, StartTime: &started},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	d.RunID = "run2"
	for _, p := range []rotation.Phase{rotation.Introduce, rotation.Promote} {
		if _, err := k.Act(ctx, p, d); err != nil {
			t.Fatal(err)
		}
	}
	d.RunID = "run3"
	_, err := k.Act(ctx, rotation.Introduce, d)
	if err == nil || !strings.Contains(err.Error(), "still-on-blue") {
		t.Fatalf("got %v, want introduce refused naming the pod on blue", err)
	}
}

func TestNoStatementEverCarriesAPlaintextPassword(t *testing.T) {
	ctx := context.Background()
	k, pg, c, d := fixture(t)
	if _, err := k.Act(ctx, rotation.Introduce, d); err != nil {
		t.Fatal(err)
	}
	_, pwd := passwordOf(t, urlSecret(t, c).Data["url.next"])
	for _, q := range pg.stmts {
		if strings.Contains(q, pwd) {
			t.Fatalf("a statement carries the password: %s", q)
		}
	}
	// What was sent is a verifier that proves the password, so the login works.
	v := pg.verifiers["shop_blue"]
	if !verifies(t, v, pwd) {
		t.Fatalf("the verifier %q does not match the password", v)
	}
}

func verifies(t *testing.T, verifier, password string) bool {
	t.Helper()
	var iter int
	var salt64, stored64, server64 string
	head, keys, _ := strings.Cut(strings.TrimPrefix(verifier, "SCRAM-SHA-256$"), "$")
	if _, err := fmt.Sscanf(head, "%d:", &iter); err != nil {
		return false
	}
	salt64 = head[strings.Index(head, ":")+1:]
	stored64, server64, _ = strings.Cut(keys, ":")
	salt, _ := base64.StdEncoding.DecodeString(salt64)
	salted, err := pbkdf2.Key(sha256.New, password, salt, iter, sha256.Size)
	if err != nil {
		return false
	}
	stored := sha256.Sum256(hmacSHA256(salted, "Client Key"))
	server := hmacSHA256(salted, "Server Key")
	return base64.StdEncoding.EncodeToString(stored[:]) == stored64 && base64.StdEncoding.EncodeToString(server) == server64
}

func TestAPhaseSentTwiceChangesNothingTheSecondTime(t *testing.T) {
	ctx := context.Background()
	k, pg, c, d := fixture(t)
	if _, err := k.Act(ctx, rotation.Introduce, d); err != nil {
		t.Fatal(err)
	}
	first := string(urlSecret(t, c).Data["url.next"])
	n := len(pg.stmts)
	if _, err := k.Act(ctx, rotation.Introduce, d); err != nil {
		t.Fatal(err)
	}
	if string(urlSecret(t, c).Data["url.next"]) != first || len(pg.stmts) != n {
		t.Fatal("a re-sent introduce must not set another password")
	}
	if _, err := k.Act(ctx, rotation.Promote, d); err != nil {
		t.Fatal(err)
	}
	after := string(urlSecret(t, c).Data["url"])
	if _, err := k.Act(ctx, rotation.Promote, d); err != nil {
		t.Fatal(err)
	}
	if string(urlSecret(t, c).Data["url"]) != after {
		t.Fatal("a re-sent promote must not move the URL again")
	}
}

func TestARetriedPromoteRestartsDependentsStillOnThePreviousValue(t *testing.T) {
	ctx := context.Background()
	long := metav1.NewTime(time.Now().Add(-24 * time.Hour))
	stale := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "shop-old", Namespace: ns},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Env: []corev1.EnvVar{{Name: "DATABASE_URL",
			ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "postgres-url"}, Key: "url"}}}}}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, StartTime: &long},
	}
	k, _, c, d := fixture(t, stale)
	clock := time.Now()
	k.now = func() time.Time { clock = clock.Add(time.Minute); return clock }
	for _, p := range []rotation.Phase{rotation.Introduce, rotation.Promote} {
		if _, err := k.Act(ctx, p, d); err != nil {
			t.Fatal(err)
		}
	}
	restartedAt := func() string {
		dep, err := c.Apps.Deployments(ns).Get(ctx, "shop", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return dep.Spec.Template.Annotations["kubectl.kubernetes.io/restartedAt"]
	}
	first := restartedAt()
	if _, err := k.Act(ctx, rotation.Promote, d); err != nil {
		t.Fatal(err)
	}
	if restartedAt() == first {
		t.Fatal("a retried promote left a dependent on the previous value without restarting it")
	}
}

func TestRollbackNeverRestoresAPreviousValueAnotherRunLeft(t *testing.T) {
	ctx := context.Background()
	k, _, c, d := fixture(t)
	act := func(run string, phases ...rotation.Phase) {
		t.Helper()
		d.RunID = run
		for _, p := range phases {
			if _, err := k.Act(ctx, p, d); err != nil {
				t.Fatalf("%s %s: %v", run, p, err)
			}
		}
	}
	act("run1", rotation.Introduce, rotation.Promote, rotation.Retire)
	// run2 moves blue → green and is abandoned, leaving url.previous = blue.
	act("run2", rotation.Introduce, rotation.Promote)
	// run3 resets blue's password, then its introduce check fails and a
	// person rolls back. Blue's old password no longer works.
	act("run3", rotation.Introduce, rotation.Rollback)
	if u, _ := passwordOf(t, urlSecret(t, c).Data["url"]); u != "shop_green" {
		t.Fatalf("after rollback the application uses %s; a run that promoted nothing must leave it on green", u)
	}
}

func TestRollbackPutsThePreviousLoginBack(t *testing.T) {
	ctx := context.Background()
	k, _, c, d := fixture(t)
	for _, p := range []rotation.Phase{rotation.Introduce, rotation.Promote} {
		if _, err := k.Act(ctx, p, d); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := k.Act(ctx, rotation.Rollback, d); err != nil {
		t.Fatal(err)
	}
	if u, _ := passwordOf(t, urlSecret(t, c).Data["url"]); u != "shop" {
		t.Fatalf("after rollback the application uses %s", u)
	}
}

func TestRetireRefusesWhileAPodStillHoldsTheOldValue(t *testing.T) {
	ctx := context.Background()
	long := metav1.NewTime(time.Now().Add(-24 * time.Hour))
	stale := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "undeclared-reader", Namespace: ns},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Env: []corev1.EnvVar{{Name: "DATABASE_URL",
			ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: corev1.LocalObjectReference{Name: "postgres-url"}, Key: "url"}}}}}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, StartTime: &long},
	}
	k, _, _, d := fixture(t, stale)
	for _, p := range []rotation.Phase{rotation.Introduce, rotation.Promote} {
		if _, err := k.Act(ctx, p, d); err != nil {
			t.Fatal(err)
		}
	}
	_, err := k.Act(ctx, rotation.Retire, d)
	if err == nil || !strings.Contains(err.Error(), "undeclared-reader") {
		t.Fatalf("got %v, want retire refused naming the pod", err)
	}
}

func TestARetireWaitsForTheOldLoginsLastSessions(t *testing.T) {
	ctx := context.Background()
	k, pg, _, d := fixture(t)
	// The first rotation retires the owner as a login, whose sessions are the
	// admin's own; the second retires blue, whose sessions are the application's.
	for _, run := range []string{"run1", "run2"} {
		d.RunID = run
		for _, p := range []rotation.Phase{rotation.Introduce, rotation.Promote, rotation.Retire} {
			if _, err := k.Act(ctx, p, d); err != nil {
				t.Fatal(err)
			}
		}
	}
	pg.sessions["shop_blue"] = 3
	if g, _ := k.Gate(ctx, rotation.Retire, d); !g.Pending || g.OK {
		t.Fatalf("open sessions make the gate pending, not failed: %+v", g)
	}
	pg.sessions["shop_blue"] = 0
	if g, _ := k.Gate(ctx, rotation.Retire, d); !g.OK {
		t.Fatalf("no sessions left: %+v", g)
	}
}

func TestAURLPointingAtAnotherDatabaseIsRefused(t *testing.T) {
	ctx := context.Background()
	k, _, _, d := fixture(t)
	d.Database.Host = "elsewhere.example"
	if _, err := k.Act(ctx, rotation.Introduce, d); err == nil || strings.Contains(err.Error(), adminPw) {
		t.Fatalf("got %v: refused, and without repeating the DSN", err)
	}
}
