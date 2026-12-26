// Package pgroles rotates a Postgres application password with no failed
// connections. A role holds one password, so overlap needs two roles: the
// application logs in as <owner>_blue or <owner>_green, and each session acts as
// <owner> (ALTER ROLE … SET role), so objects a migration creates stay owned by
// the owner whichever login created them. A rotation sets a fresh password on
// the idle login, moves the application onto it, and then disables the other.
//
// The agent holds no state between phases. The URL Secret carries it: the
// pending DSN under url.next, the previous one under url.previous, and the run
// and promote time in its annotations.
//
// Passwords reach Postgres only as SCRAM verifiers computed here. Postgres logs
// a failing statement verbatim (log_min_error_statement defaults to error), and
// a verifier in a log line opens nothing.
package pgroles

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/lib/pq"
	corev1 "k8s.io/api/core/v1"

	"github.com/ArmornetIO/axa/secrets/rotation"
	"github.com/ArmornetIO/axa/secrets/rotation/kube"
)

// Keys and annotations on the URL Secret.
const (
	keyURL      = "url"
	keyNext     = "url.next"
	keyPrevious = "url.previous"

	annPromotedAt    = "armornet.io/rotation-promoted-at"
	annPromotedRun   = "armornet.io/rotation-promoted-run"
	annRetiredRun    = "armornet.io/rotation-retired-run"
	annRolledBackRun = "armornet.io/rotation-rolled-back-run"
	// annRetiredLogin is the login retire disabled, for its gate to watch:
	// url.previous, which named it, is gone by then.
	annRetiredLogin = "armornet.io/rotation-retired-login"
)

// Name is the kind as a declaration names it.
const Name = "pg-alternating-roles"

// Kind is pg-alternating-roles. A placeholder admin password a bootstrap job
// wrote before the database existed is the live password once the database is
// initialised with it, so it is read like any other, never treated as unset.
type Kind struct {
	client  func() (*kube.Client, error)
	connect func(dsn string) (*sql.DB, error)
	rollout time.Duration
	poll    time.Duration
	now     func() time.Time
}

// New builds the kind. client is the cluster (kube.Lazy in production); a nil
// connect opens lib/pq.
func New(client func() (*kube.Client, error), rollout time.Duration, connect func(dsn string) (*sql.DB, error)) *Kind {
	if connect == nil {
		connect = func(dsn string) (*sql.DB, error) { return sql.Open("postgres", dsn) }
	}
	return &Kind{client: client, connect: connect, rollout: rollout, poll: 2 * time.Second, now: time.Now}
}

var _ rotation.Kind = (*Kind)(nil)

func (k *Kind) Name() string { return Name }
func (k *Kind) Phases() []rotation.Phase {
	return []rotation.Phase{rotation.Introduce, rotation.Promote, rotation.Retire}
}

// target is everything a phase reads before it acts.
type target struct {
	c        *kube.Client
	urlLoc   rotation.Location
	admin    rotation.Location
	owner    string
	secret   *corev1.Secret
	current  *url.URL
	adminPwd string
}

func (k *Kind) load(ctx context.Context, d rotation.Declaration) (*target, error) {
	if d.Database == nil || d.Database.Owner == "" {
		return nil, errors.New("pgroles: the declaration names no database owner")
	}
	urlLoc, err := d.Location("url")
	if err != nil {
		return nil, err
	}
	admin, err := d.Location("admin")
	if err != nil {
		return nil, err
	}
	c, err := k.client()
	if err != nil {
		return nil, err
	}
	sec, err := c.GetSecret(ctx, urlLoc.Namespace, urlLoc.Secret)
	if err != nil {
		return nil, fmt.Errorf("pgroles: read %s/%s: %w", urlLoc.Namespace, urlLoc.Secret, err)
	}
	cur, err := parseDSN(string(sec.Data[keyURL]))
	if err != nil {
		return nil, err
	}
	// The declaration says which database this is; a URL Secret that points
	// anywhere else is refused rather than rotated.
	if d.Database.Host != "" && cur.Hostname() != d.Database.Host {
		return nil, fmt.Errorf("pgroles: %s/%s points at host %q, but the declaration names %q", urlLoc.Namespace, urlLoc.Secret, cur.Hostname(), d.Database.Host)
	}
	adminSec, err := c.GetSecret(ctx, admin.Namespace, admin.Secret)
	if err != nil {
		return nil, fmt.Errorf("pgroles: read %s/%s: %w", admin.Namespace, admin.Secret, err)
	}
	key := "POSTGRES_PASSWORD"
	if len(admin.Keys) > 0 {
		key = admin.Keys[0]
	}
	pwd, ok := adminSec.Data[key]
	if !ok || len(pwd) == 0 {
		return nil, fmt.Errorf("pgroles: %s/%s has no %s", admin.Namespace, admin.Secret, key)
	}
	return &target{c: c, urlLoc: urlLoc, admin: admin, owner: d.Database.Owner, secret: sec, current: cur, adminPwd: string(pwd)}, nil
}

// parseDSN never repeats the DSN in its error: it holds a password.
func parseDSN(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || u.User == nil || u.Hostname() == "" {
		return nil, errors.New("pgroles: the URL Secret's value is not a postgres:// DSN with a user and host")
	}
	return u, nil
}

func withUser(u *url.URL, user, password string) *url.URL {
	c := *u
	c.User = url.UserPassword(user, password)
	return &c
}

func (t *target) adminDB(k *Kind) (*sql.DB, error) {
	return k.connect(withUser(t.current, t.owner, t.adminPwd).String())
}

// slots names the two logins; idle is the one the application is not using.
func (t *target) slots() (current, idle string) {
	current = t.current.User.Username()
	blue, green := t.owner+"_blue", t.owner+"_green"
	if current == blue {
		return current, green
	}
	return current, blue
}

func (k *Kind) Act(ctx context.Context, p rotation.Phase, d rotation.Declaration) (rotation.Result, error) {
	t, err := k.load(ctx, d)
	if err != nil {
		return rotation.Result{}, err
	}
	switch p {
	case rotation.Introduce:
		return k.introduce(ctx, t, d)
	case rotation.Promote:
		return k.promote(ctx, t, d)
	case rotation.Retire:
		return k.retire(ctx, t, d)
	case rotation.Rollback:
		return k.rollback(ctx, t, d)
	}
	return rotation.Result{}, rotation.ErrPhaseNotSupported
}

// previousFingerprint is the fingerprint of the password the application uses
// now, but only when this kind generated it. The first rotation starts from the
// owner's password, which a person chose and may be weak: an unsalted hash
// prefix of it, stored on the server, would be an offline guessing oracle.
func (t *target) previousFingerprint() string {
	if t.current.User.Username() == t.owner {
		return ""
	}
	pwd, _ := t.current.User.Password()
	return rotation.Fingerprint(pwd)
}

func (k *Kind) introduce(ctx context.Context, t *target, d rotation.Declaration) (rotation.Result, error) {
	if t.secret.Annotations[rotation.AnnotationRun] == d.RunID && len(t.secret.Data[keyNext]) > 0 {
		next, err := parseDSN(string(t.secret.Data[keyNext]))
		if err != nil {
			return rotation.Result{}, err
		}
		nextPwd, _ := next.User.Password()
		return rotation.Result{Detail: "already introduced for this run", Fingerprints: rotation.Fingerprints{Previous: t.previousFingerprint(), Next: rotation.Fingerprint(nextPwd)}}, nil
	}
	_, idle := t.slots()
	if err := k.idleIsFree(ctx, t, idle); err != nil {
		return rotation.Result{}, err
	}
	db, err := t.adminDB(k)
	if err != nil {
		return rotation.Result{}, err
	}
	defer db.Close()
	adopted, err := ensureLogins(ctx, db, t.owner)
	if err != nil {
		return rotation.Result{}, err
	}
	pwd, err := newPassword()
	if err != nil {
		return rotation.Result{}, err
	}
	verifier, err := scramVerifier(pwd)
	if err != nil {
		return rotation.Result{}, err
	}
	if _, err := db.ExecContext(ctx, "ALTER ROLE "+pq.QuoteIdentifier(idle)+" WITH LOGIN PASSWORD "+pq.QuoteLiteral(verifier)); err != nil {
		return rotation.Result{}, fmt.Errorf("pgroles: set the idle login's password: %w", err)
	}
	next := withUser(t.current, idle, pwd).String()
	if err := t.c.UpdateSecret(ctx, t.urlLoc.Namespace, t.urlLoc.Secret, func(s *corev1.Secret) error {
		s.Data[keyNext] = []byte(next)
		s.Annotations[rotation.AnnotationRun] = d.RunID
		s.Annotations[rotation.AnnotationSlot] = idle
		return nil
	}); err != nil {
		return rotation.Result{}, err
	}
	detail := "set a fresh password on the idle login " + idle
	if adopted {
		detail = "created the two alternating logins, then " + detail
	}
	return rotation.Result{Detail: detail, Fingerprints: rotation.Fingerprints{Previous: t.previousFingerprint(), Next: rotation.Fingerprint(pwd)}}, nil
}

// idleIsFree refuses to reset the idle login while pods may still use it. That
// happens when an earlier rotation promoted and never retired (it was abandoned
// or held): url.previous still names the idle login, and any pod that predates
// that promote connects with its password.
func (k *Kind) idleIsFree(ctx context.Context, t *target, idle string) error {
	prevRaw := t.secret.Data[keyPrevious]
	if len(prevRaw) == 0 {
		return nil
	}
	prev, err := parseDSN(string(prevRaw))
	if err != nil || prev.User.Username() != idle {
		return err
	}
	promotedAt, err := time.Parse(time.RFC3339, t.secret.Annotations[annPromotedAt])
	if err != nil {
		return errors.New("pgroles: an earlier rotation left " + idle + " in use with no promote time recorded; retire or roll it back first")
	}
	stale, err := t.c.PodsStartedBefore(ctx, t.urlLoc.Namespace, t.urlLoc.Secret, promotedAt)
	if err != nil {
		return err
	}
	if len(stale) > 0 {
		return fmt.Errorf("pgroles: an earlier rotation never retired %s and pods still use it (%s); restart them first", idle, strings.Join(stale, ", "))
	}
	return nil
}

// ensureLogins creates <owner>_blue and <owner>_green when missing. Both act as
// the owner for every session, so nothing about who owns what changes.
func ensureLogins(ctx context.Context, db *sql.DB, owner string) (created bool, err error) {
	for _, role := range []string{owner + "_blue", owner + "_green"} {
		var exists bool
		if err := db.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)", role).Scan(&exists); err != nil {
			return created, fmt.Errorf("pgroles: look up %s: %w", role, err)
		}
		if exists {
			continue
		}
		q := pq.QuoteIdentifier(role)
		if _, err := db.ExecContext(ctx, "CREATE ROLE "+q+" NOLOGIN IN ROLE "+pq.QuoteIdentifier(owner)); err != nil {
			return created, fmt.Errorf("pgroles: create %s: %w", role, err)
		}
		if _, err := db.ExecContext(ctx, "ALTER ROLE "+q+" SET role = "+pq.QuoteLiteral(owner)); err != nil {
			return created, fmt.Errorf("pgroles: make %s act as %s: %w", role, owner, err)
		}
		created = true
	}
	return created, nil
}

func (k *Kind) promote(ctx context.Context, t *target, d rotation.Declaration) (rotation.Result, error) {
	if t.secret.Annotations[annPromotedRun] == d.RunID {
		// The Secret moving is only half of promote: an earlier attempt can have
		// written it and then failed to restart a dependent. Restart again while
		// any pod still predates promote, or retire would refuse forever.
		return k.restartStale(ctx, t, d, "already promoted")
	}
	if len(t.secret.Data[keyNext]) == 0 || t.secret.Annotations[rotation.AnnotationRun] != d.RunID {
		return rotation.Result{}, errors.New("pgroles: nothing introduced for this run to promote")
	}
	at := k.now().UTC()
	if err := t.c.UpdateSecret(ctx, t.urlLoc.Namespace, t.urlLoc.Secret, func(s *corev1.Secret) error {
		s.Data[keyPrevious] = s.Data[keyURL]
		s.Data[keyURL] = s.Data[keyNext]
		delete(s.Data, keyNext)
		s.Annotations[annPromotedAt] = at.Format(time.RFC3339)
		s.Annotations[annPromotedRun] = d.RunID
		return nil
	}); err != nil {
		return rotation.Result{}, err
	}
	if err := k.restart(ctx, t.c, d, at); err != nil {
		return rotation.Result{}, err
	}
	return rotation.Result{Detail: fmt.Sprintf("moved the application onto %s and restarted %d dependents", t.secret.Annotations[rotation.AnnotationSlot], len(d.Dependents))}, nil
}

// restartStale finishes a promote or rollback whose Secret write landed: it
// restarts the dependents if any pod still predates the recorded move.
func (k *Kind) restartStale(ctx context.Context, t *target, d rotation.Declaration, done string) (rotation.Result, error) {
	movedAt, err := time.Parse(time.RFC3339, t.secret.Annotations[annPromotedAt])
	if err != nil {
		return rotation.Result{}, errors.New("pgroles: no promote time recorded")
	}
	stale, err := t.c.PodsStartedBefore(ctx, t.urlLoc.Namespace, t.urlLoc.Secret, movedAt)
	if err != nil {
		return rotation.Result{}, err
	}
	if len(stale) == 0 {
		return rotation.Result{Detail: done + " for this run"}, nil
	}
	if err := k.restart(ctx, t.c, d, k.now().UTC()); err != nil {
		return rotation.Result{}, err
	}
	return rotation.Result{Detail: fmt.Sprintf("%s; restarted %d dependents still on the earlier value", done, len(d.Dependents))}, nil
}

func (k *Kind) restart(ctx context.Context, c *kube.Client, d rotation.Declaration, at time.Time) error {
	for _, dep := range d.Dependents {
		if err := c.RestartDeployment(ctx, dep.Namespace, dep.Name, at); err != nil {
			return fmt.Errorf("pgroles: restart %s/%s: %w", dep.Namespace, dep.Name, err)
		}
	}
	return nil
}

func (k *Kind) retire(ctx context.Context, t *target, d rotation.Declaration) (rotation.Result, error) {
	if t.secret.Annotations[annRetiredRun] == d.RunID {
		return rotation.Result{Detail: "already retired for this run"}, nil
	}
	prevRaw := t.secret.Data[keyPrevious]
	if len(prevRaw) == 0 {
		return rotation.Result{}, errors.New("pgroles: no previous login recorded to retire")
	}
	prev, err := parseDSN(string(prevRaw))
	if err != nil {
		return rotation.Result{}, err
	}
	// A pod that started before promote still holds the old DSN, idle pool or
	// not. Retiring under it would break it on its next connection.
	promotedAt, err := time.Parse(time.RFC3339, t.secret.Annotations[annPromotedAt])
	if err != nil {
		return rotation.Result{}, errors.New("pgroles: no promote time recorded")
	}
	stale, err := t.c.PodsStartedBefore(ctx, t.urlLoc.Namespace, t.urlLoc.Secret, promotedAt)
	if err != nil {
		return rotation.Result{}, err
	}
	if len(stale) > 0 {
		return rotation.Result{}, fmt.Errorf("pgroles: pods still hold the previous value (%s); declare their Deployment as a dependent", strings.Join(stale, ", "))
	}
	old := prev.User.Username()
	detail := "disabled the previous login " + old
	if old == t.owner {
		// First rotation of this database: the application used the owner
		// directly. The owner's password is the admin credential the agent
		// itself uses, a separate secret, so it stays.
		detail = "the application no longer logs in as the owner; the owner's password is the admin credential and is left as it is"
	} else {
		db, err := t.adminDB(k)
		if err != nil {
			return rotation.Result{}, err
		}
		defer db.Close()
		// NOLOGIN as well: a null password stops password auth only, and a trust
		// or cert line in pg_hba.conf would still let the login in.
		if _, err := db.ExecContext(ctx, "ALTER ROLE "+pq.QuoteIdentifier(old)+" WITH NOLOGIN PASSWORD NULL"); err != nil {
			return rotation.Result{}, fmt.Errorf("pgroles: disable %s: %w", old, err)
		}
	}
	if err := t.c.UpdateSecret(ctx, t.urlLoc.Namespace, t.urlLoc.Secret, func(s *corev1.Secret) error {
		delete(s.Data, keyPrevious)
		s.Annotations[annRetiredRun] = d.RunID
		s.Annotations[annRetiredLogin] = old
		return nil
	}); err != nil {
		return rotation.Result{}, err
	}
	return rotation.Result{Detail: detail}, nil
}

func (k *Kind) rollback(ctx context.Context, t *target, d rotation.Declaration) (rotation.Result, error) {
	if t.secret.Annotations[annRetiredRun] == d.RunID {
		return rotation.Result{}, rotation.ErrPhaseNotSupported
	}
	if t.secret.Annotations[annRolledBackRun] == d.RunID {
		// Moving the Secret back is half of rollback; restart again while any
		// pod still predates it, as a retried promote does.
		return k.restartStale(ctx, t, d, "already rolled back")
	}
	// Only this run's own promote is undone. url.previous left by an earlier,
	// abandoned run names a login whose password may since have been reset, and
	// restoring it would put every dependent on a login that fails.
	prev := t.secret.Data[keyPrevious]
	if len(prev) == 0 || t.secret.Annotations[annPromotedRun] != d.RunID {
		return rotation.Result{Detail: "this run promoted nothing; the application is on the value it had"}, nil
	}
	at := k.now().UTC()
	if err := t.c.UpdateSecret(ctx, t.urlLoc.Namespace, t.urlLoc.Secret, func(s *corev1.Secret) error {
		s.Data[keyURL] = prev
		delete(s.Data, keyPrevious)
		delete(s.Annotations, annPromotedRun)
		s.Annotations[annPromotedAt] = at.Format(time.RFC3339)
		s.Annotations[annRolledBackRun] = d.RunID
		return nil
	}); err != nil {
		return rotation.Result{}, err
	}
	if err := k.restart(ctx, t.c, d, at); err != nil {
		return rotation.Result{}, err
	}
	return rotation.Result{Detail: "moved the application back onto the previous login"}, nil
}

func (k *Kind) Gate(ctx context.Context, p rotation.Phase, d rotation.Declaration) (rotation.GateResult, error) {
	t, err := k.load(ctx, d)
	if err != nil {
		return rotation.GateResult{}, err
	}
	switch p {
	case rotation.Introduce:
		return k.idleLogsIn(ctx, t)
	case rotation.Promote, rotation.Rollback:
		return k.dependentsRolledOut(ctx, t.c, d)
	case rotation.Retire:
		return k.oldLoginUnused(ctx, t)
	}
	return rotation.GateResult{}, rotation.ErrPhaseNotSupported
}

// idleLogsIn proves the new password works and that a session through it acts
// as the owner, so the application will see exactly what it sees today.
func (k *Kind) idleLogsIn(ctx context.Context, t *target) (rotation.GateResult, error) {
	next, err := parseDSN(string(t.secret.Data[keyNext]))
	if err != nil {
		return rotation.GateResult{Detail: "no pending login to check"}, nil
	}
	db, err := k.connect(next.String())
	if err != nil {
		return rotation.GateResult{}, err
	}
	defer db.Close()
	var sessionUser, currentUser string
	if err := db.QueryRowContext(ctx, "SELECT session_user, current_user").Scan(&sessionUser, &currentUser); err != nil {
		return rotation.GateResult{Detail: "the new login could not connect: " + err.Error()}, nil
	}
	if sessionUser != next.User.Username() || currentUser != t.owner {
		return rotation.GateResult{Detail: fmt.Sprintf("logged in as %s acting as %s; want acting as %s", sessionUser, currentUser, t.owner)}, nil
	}
	return rotation.GateResult{OK: true, Detail: sessionUser + " logs in and acts as " + t.owner}, nil
}

func (k *Kind) dependentsRolledOut(ctx context.Context, c *kube.Client, d rotation.Declaration) (rotation.GateResult, error) {
	for _, dep := range d.Dependents {
		if err := c.WaitRollout(ctx, dep.Namespace, dep.Name, k.rollout, k.poll); err != nil {
			return rotation.GateResult{Detail: fmt.Sprintf("%s/%s: %v", dep.Namespace, dep.Name, err)}, nil
		}
	}
	return rotation.GateResult{OK: true, Detail: fmt.Sprintf("%d dependents rolled out and available", len(d.Dependents))}, nil
}

// oldLoginUnused waits for the previous login's last sessions to end. Its
// password is already gone, so no new one can start.
func (k *Kind) oldLoginUnused(ctx context.Context, t *target) (rotation.GateResult, error) {
	old := t.secret.Annotations[annRetiredLogin]
	switch old {
	case "":
		return rotation.GateResult{Detail: "retire has not recorded which login it disabled"}, nil
	case t.owner:
		// The owner keeps its password and its sessions (this agent's, a
		// migration's); stale application pods were refused before retire.
		return rotation.GateResult{OK: true, Detail: "the application no longer logs in as " + t.owner}, nil
	}
	db, err := t.adminDB(k)
	if err != nil {
		return rotation.GateResult{}, err
	}
	defer db.Close()
	var n int64
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM pg_stat_activity WHERE usename = $1 AND pid <> pg_backend_pid()", old).Scan(&n); err != nil {
		return rotation.GateResult{}, err
	}
	if n > 0 {
		return rotation.GateResult{Pending: true, Detail: fmt.Sprintf("%d sessions of %s still open", n, old)}, nil
	}
	return rotation.GateResult{OK: true, Detail: "no sessions of " + old + " remain"}, nil
}

// newPassword is 32 random bytes as hex: ASCII only, so SCRAM's SASLprep step
// leaves it unchanged and the verifier matches what a client sends.
func newPassword() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

const scramIterations = 4096

// scramVerifier is the SCRAM-SHA-256 verifier Postgres stores for password
// (RFC 7677, the format pg's own client libraries send for a pre-hashed
// password): SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>.
func scramVerifier(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	salted, err := pbkdf2.Key(sha256.New, password, salt, scramIterations, sha256.Size)
	if err != nil {
		return "", err
	}
	clientKey := hmacSHA256(salted, "Client Key")
	stored := sha256.Sum256(clientKey)
	serverKey := hmacSHA256(salted, "Server Key")
	enc := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", scramIterations, enc(salt), enc(stored[:]), enc(serverKey)), nil
}

func hmacSHA256(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}
