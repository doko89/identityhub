//go:build integration

package postgres

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// Given a repeatable-read snapshot, when users, sessions and API keys are
// seeded inside it, then readStats moves by exactly the seeded live rows:
// expired sessions, anonymous sessions, revoked and expired keys never count.
func TestReadStatsCountsOnlyLiveRows(t *testing.T) {
	db := testDB(t)
	ctx := context.Background()
	tx, err := db.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	before, err := readStats(ctx, tx)
	if err != nil {
		t.Fatalf("readStats before: %v", err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, q, args...); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	tag := uuid.NewString()[:8]
	active, disabled, ldapUser := uuid.New(), uuid.New(), uuid.New()
	for _, u := range []struct {
		id     uuid.UUID
		source string
		on     bool
	}{{active, "local", true}, {disabled, "local", false}, {ldapUser, "ldap", true}} {
		exec(`INSERT INTO users (id, username, email, source, is_active) VALUES ($1,$2,$3,$4,$5)`,
			u.id, "stats-"+tag+"-"+u.id.String()[:4], "stats@example.com", u.source, u.on)
	}
	// Two live logins, one expired login, one anonymous (unregistered) session.
	for _, s := range []struct {
		token, expiry string
		user          bool
	}{
		{"live-a-" + tag, "now() + interval '1 hour'", true},
		{"live-b-" + tag, "now() + interval '1 hour'", true},
		{"dead-" + tag, "now() - interval '1 hour'", true},
		{"anon-" + tag, "now() + interval '1 hour'", false},
	} {
		exec(`INSERT INTO sessions (token, data, expiry) VALUES ($1, ''::bytea, `+s.expiry+`)`, s.token)
		if s.user {
			exec(`INSERT INTO user_sessions (user_id, session_token) VALUES ($1,$2)`, active, s.token)
		}
	}
	// One live key (no expiry), one live with future expiry, one revoked, one expired.
	for i, k := range []string{"NULL, NULL", "now() + interval '1 day', NULL", "NULL, now()", "now() - interval '1 day', NULL"} {
		exec(`INSERT INTO api_keys (user_id, name, key_prefix, key_hash, expires_at, revoked_at)
			VALUES ($1, 'k', 'ih_', $2, `+k+`)`, active, []byte(tag+string(rune('a'+i))))
	}

	after, err := readStats(ctx, tx)
	if err != nil {
		t.Fatalf("readStats after: %v", err)
	}
	wantUsers := map[userKey]float64{
		{"local", true}: 1, {"local", false}: 1, {"ldap", true}: 1, {"ldap", false}: 0,
	}
	for k, d := range wantUsers {
		if got := after.users[k] - before.users[k]; got != d {
			t.Errorf("users%+v delta = %v, want %v", k, got, d)
		}
	}
	if got := after.sessions - before.sessions; got != 2 {
		t.Errorf("active sessions delta = %v, want 2", got)
	}
	if got := after.apiKeys - before.apiKeys; got != 2 {
		t.Errorf("active api keys delta = %v, want 2", got)
	}
}

// Given a working database, when Prometheus scrapes, then pool and stats
// series are exported with the documented names; the snapshot is cached
// for the TTL so a burst of scrapes queries the database once.
func TestMetricsCollectorExports(t *testing.T) {
	db := testDB(t)
	c := NewMetricsCollector(db, nil)
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(c)

	want := []string{
		"identityhub_db_pool_connections", "identityhub_db_pool_acquire_total",
		"identityhub_db_pool_acquire_wait_total", "identityhub_db_pool_acquire_seconds_total",
		"identityhub_users", "identityhub_active_sessions", "identityhub_active_api_keys",
		"identityhub_stats_scrape_errors_total",
	}
	n, err := testutil.GatherAndCount(reg, want...)
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	// 4 pool states + 3 pool counters + 4 user series + sessions + keys + errors.
	if n != 4+3+4+1+1+1 {
		t.Errorf("series = %d, want 14", n)
	}
	if err := testutil.GatherAndCompare(reg, strings.NewReader(`
# HELP identityhub_stats_scrape_errors_total Failed reads of the user/session/API key gauges.
# TYPE identityhub_stats_scrape_errors_total counter
identityhub_stats_scrape_errors_total 0
`), "identityhub_stats_scrape_errors_total"); err != nil {
		t.Error(err)
	}
	first := c.readAt
	if _, err := reg.Gather(); err != nil {
		t.Fatal(err)
	}
	if !c.readAt.Equal(first) {
		t.Errorf("second scrape within TTL re-queried the database")
	}
}

// Given an unreachable database, when Prometheus scrapes, then the scrape
// still succeeds: pool series stay, stats series are dropped and the
// error counter moves.
func TestMetricsCollectorDegradesOnError(t *testing.T) {
	db := testDB(t)
	db.Close() // pgxpool.Close is idempotent, so the test cleanup stays safe.
	c := NewMetricsCollector(db, nil)
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(c)
	if n, err := testutil.GatherAndCount(reg, "identityhub_users", "identityhub_active_sessions"); err != nil || n != 0 {
		t.Errorf("stats series on error = %d (%v), want 0", n, err)
	}
	if n, _ := testutil.GatherAndCount(reg, "identityhub_db_pool_connections"); n != 4 {
		t.Errorf("pool series on error = %d, want 4", n)
	}
	if got := c.errors.Load(); got < 1 {
		t.Errorf("scrape errors = %d, want >= 1", got)
	}
}
