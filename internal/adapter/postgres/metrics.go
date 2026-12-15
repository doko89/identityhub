package postgres

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	// statsTTL bounds how often scrapes hit the database for the COUNT
	// gauges; the next scrape after a failure is the retry.
	statsTTL = 30 * time.Second
	// statsTimeout keeps a slow database from stalling the scrape.
	statsTimeout = 3 * time.Second
)

var (
	poolConnsDesc = prometheus.NewDesc("identityhub_db_pool_connections",
		"Postgres pool connections by state (acquired, idle, total, max).", []string{"state"}, nil)
	poolAcquireDesc = prometheus.NewDesc("identityhub_db_pool_acquire_total",
		"Connections acquired from the Postgres pool.", nil, nil)
	poolWaitDesc = prometheus.NewDesc("identityhub_db_pool_acquire_wait_total",
		"Acquires that had to wait because the pool had no idle connection.", nil, nil)
	poolSecondsDesc = prometheus.NewDesc("identityhub_db_pool_acquire_seconds_total",
		"Total time spent acquiring Postgres pool connections.", nil, nil)
	usersDesc = prometheus.NewDesc("identityhub_users",
		"Users by source (local, ldap) and active flag.", []string{"source", "active"}, nil)
	sessionsDesc = prometheus.NewDesc("identityhub_active_sessions",
		"Unexpired logged-in sessions.", nil, nil)
	apiKeysDesc = prometheus.NewDesc("identityhub_active_api_keys",
		"API keys that are neither revoked nor expired.", nil, nil)
	statsErrorsDesc = prometheus.NewDesc("identityhub_stats_scrape_errors_total",
		"Failed reads of the user/session/API key gauges.", nil, nil)
)

type userKey struct {
	source string
	active bool
}

type stats struct {
	users    map[userKey]float64
	sessions float64
	apiKeys  float64
}

// MetricsCollector exports pool health on every scrape and the business
// gauges from a cached snapshot. A failed snapshot drops only the gauge
// series, so /metrics keeps serving the rest.
type MetricsCollector struct {
	db     *DB
	log    *slog.Logger
	errors atomic.Uint64

	mu     sync.Mutex
	cached *stats
	readAt time.Time
}

// NewMetricsCollector builds the collector; register it once on the
// registry that /metrics serves. log may be nil.
func NewMetricsCollector(db *DB, log *slog.Logger) *MetricsCollector {
	if log == nil {
		log = slog.Default()
	}
	return &MetricsCollector{db: db, log: log}
}

// Describe implements prometheus.Collector.
func (c *MetricsCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{poolConnsDesc, poolAcquireDesc, poolWaitDesc, poolSecondsDesc,
		usersDesc, sessionsDesc, apiKeysDesc, statsErrorsDesc} {
		ch <- d
	}
}

// Collect implements prometheus.Collector.
func (c *MetricsCollector) Collect(ch chan<- prometheus.Metric) {
	st := c.db.Pool.Stat()
	for state, v := range map[string]int32{
		"acquired": st.AcquiredConns(), "idle": st.IdleConns(), "total": st.TotalConns(), "max": st.MaxConns(),
	} {
		ch <- prometheus.MustNewConstMetric(poolConnsDesc, prometheus.GaugeValue, float64(v), state)
	}
	ch <- prometheus.MustNewConstMetric(poolAcquireDesc, prometheus.CounterValue, float64(st.AcquireCount()))
	ch <- prometheus.MustNewConstMetric(poolWaitDesc, prometheus.CounterValue, float64(st.EmptyAcquireCount()))
	ch <- prometheus.MustNewConstMetric(poolSecondsDesc, prometheus.CounterValue, st.AcquireDuration().Seconds())

	if s := c.snapshot(); s != nil {
		for k, v := range s.users {
			active := "false"
			if k.active {
				active = "true"
			}
			ch <- prometheus.MustNewConstMetric(usersDesc, prometheus.GaugeValue, v, k.source, active)
		}
		ch <- prometheus.MustNewConstMetric(sessionsDesc, prometheus.GaugeValue, s.sessions)
		ch <- prometheus.MustNewConstMetric(apiKeysDesc, prometheus.GaugeValue, s.apiKeys)
	}
	ch <- prometheus.MustNewConstMetric(statsErrorsDesc, prometheus.CounterValue, float64(c.errors.Load()))
}

// snapshot returns the cached stats, refreshing them past statsTTL. It
// returns nil when the refresh fails, so stale numbers are never served.
func (c *MetricsCollector) snapshot() *stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cached != nil && time.Since(c.readAt) < statsTTL {
		return c.cached
	}
	ctx, cancel := context.WithTimeout(context.Background(), statsTimeout)
	defer cancel()
	s, err := c.read(ctx)
	if err != nil {
		c.errors.Add(1)
		c.cached = nil
		c.log.Warn("metrics stats read failed", "error", err)
		return nil
	}
	c.cached, c.readAt = &s, time.Now()
	return c.cached
}

// read takes both counts from one read-only snapshot.
func (c *MetricsCollector) read(ctx context.Context) (stats, error) {
	tx, err := c.db.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return stats{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	return readStats(ctx, tx)
}

func readStats(ctx context.Context, tx pgx.Tx) (stats, error) {
	s := stats{users: map[userKey]float64{
		{"local", true}: 0, {"local", false}: 0, {"ldap", true}: 0, {"ldap", false}: 0,
	}}
	rows, err := tx.Query(ctx, `SELECT source, is_active, COUNT(*) FROM users GROUP BY source, is_active`)
	if err != nil {
		return stats{}, err
	}
	var k userKey
	var n int64
	if _, err := pgx.ForEachRow(rows, []any{&k.source, &k.active, &n}, func() error {
		s.users[k] = float64(n)
		return nil
	}); err != nil {
		return stats{}, err
	}
	var sessions, keys int64
	err = tx.QueryRow(ctx, `SELECT
		(SELECT COUNT(DISTINCT us.session_token) FROM user_sessions us
			JOIN sessions s ON s.token = us.session_token WHERE s.expiry > now()),
		(SELECT COUNT(*) FROM api_keys
			WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now()))`).Scan(&sessions, &keys)
	if err != nil {
		return stats{}, err
	}
	s.sessions, s.apiKeys = float64(sessions), float64(keys)
	return s, nil
}
