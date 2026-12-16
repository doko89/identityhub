package http

import (
	"testing"
	"time"
)

func TestAllowFixedWindow(t *testing.T) {
	now := time.Now()
	l := NewLimiter()
	l.now = func() time.Time { return now }

	for i := 0; i < 5; i++ {
		if !l.Allow("k", 5, time.Minute) {
			t.Fatalf("Allow #%d = false, want true", i+1)
		}
	}
	if l.Allow("k", 5, time.Minute) {
		t.Fatal("Allow over limit = true, want false")
	}
	if !l.Allow("other", 5, time.Minute) {
		t.Fatal("Allow(other key) = false, want true")
	}
	now = now.Add(time.Minute)
	if !l.Allow("k", 5, time.Minute) {
		t.Fatal("Allow after window = false, want true")
	}
}

func TestLockoutProgression(t *testing.T) {
	now := time.Now()
	l := NewLimiter()
	l.now = func() time.Time { return now }

	for i := 0; i < LockoutThreshold-1; i++ {
		l.NoteFailure("u")
	}
	if locked, _ := l.Locked("u"); locked {
		t.Fatal("Locked below threshold = true, want false")
	}
	l.NoteFailure("u")
	locked, wait := l.Locked("u")
	if !locked || wait <= 0 || wait > LockoutBase {
		t.Fatalf("Locked = %v, %v; want true, (0,%v]", locked, wait, LockoutBase)
	}
	// Expiry then another failure doubles the backoff.
	now = now.Add(LockoutBase + time.Second)
	if locked, _ := l.Locked("u"); locked {
		t.Fatal("Locked after expiry = true, want false")
	}
	l.NoteFailure("u")
	_, wait = l.Locked("u")
	if wait <= LockoutBase || wait > 2*LockoutBase {
		t.Fatalf("doubled wait = %v, want (%v,%v]", wait, LockoutBase, 2*LockoutBase)
	}
	// Success clears everything.
	l.Reset("u")
	if locked, _ := l.Locked("u"); locked {
		t.Fatal("Locked after reset = true, want false")
	}
}

func TestLockoutCapsAtMax(t *testing.T) {
	now := time.Now()
	l := NewLimiter()
	l.now = func() time.Time { return now }
	for i := 0; i < 50; i++ {
		l.NoteFailure("u")
	}
	_, wait := l.Locked("u")
	if wait > LockoutMax {
		t.Fatalf("wait = %v, want <= %v", wait, LockoutMax)
	}
}

func TestPurgeKeepsTableBounded(t *testing.T) {
	now := time.Now()
	l := NewLimiter()
	l.now = func() time.Time { return now }
	for i := 0; i < 300; i++ {
		l.Allow(string(rune(i)), 1, time.Second)
	}
	now = now.Add(time.Hour)
	for i := 300; i < 600; i++ {
		l.Allow(string(rune(1000+i)), 1, time.Second)
	}
	l.mu.Lock()
	n := len(l.windows)
	l.mu.Unlock()
	if n > 400 {
		t.Fatalf("windows = %d, want purge to bound growth", n)
	}
}

func TestReleaseAndBlockedFor(t *testing.T) {
	now := time.Now()
	l := NewLimiter()
	l.now = func() time.Time { return now }

	if got := l.BlockedFor("w", "u"); got != 0 {
		t.Fatalf("BlockedFor fresh = %v, want 0", got)
	}
	for i := 0; i < 3; i++ {
		l.Allow("w", 3, time.Minute)
	}
	if got := l.BlockedFor("w"); got != time.Minute {
		t.Fatalf("BlockedFor exhausted window = %v, want 1m", got)
	}
	for i := 0; i < LockoutThreshold; i++ {
		l.NoteFailure("u")
	}
	if got := l.BlockedFor("u", "w"); got != time.Minute {
		t.Fatalf("BlockedFor lockout = %v, want 1m", got)
	}

	l.Release("w", "u", "never-seen")
	if got := l.BlockedFor("w", "u"); got != 0 {
		t.Fatalf("BlockedFor after Release = %v, want 0", got)
	}
	if !l.Allow("w", 3, time.Minute) {
		t.Fatal("Allow after Release = false, want true")
	}
	if locked, _ := l.Locked("u"); locked {
		t.Fatal("Locked after Release = true, want false")
	}
}

func TestBlockedForIgnoresPartialWindow(t *testing.T) {
	l := NewLimiter()
	l.Allow("w", 3, time.Minute)
	if got := l.BlockedFor("w"); got != 0 {
		t.Fatalf("BlockedFor under limit = %v, want 0", got)
	}
}
