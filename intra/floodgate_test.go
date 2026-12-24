// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package intra

import (
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(start time.Time) *fakeClock {
	return &fakeClock{now: start}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newTestFloodGate(clk *fakeClock) *floodGate {
	cfg := defaultFloodGateConfig()
	cfg.now = clk.Now
	return newFloodGate(cfg)
}

func TestFloodGatePassThenTrip(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	dst := netip.MustParseAddrPort("[2001:db8::1]:443")

	for i := 1; i <= defaultFloodTripThreshold; i++ {
		act := g.recordBlock("10042", "tcp", dst)
		if act != floodPass {
			t.Fatalf("hit %d: got %v, want floodPass", i, act)
		}
		if got := g.active.Load(); got != 0 {
			t.Fatalf("hit %d: active=%d, want 0", i, got)
		}
	}

	act := g.recordBlock("10042", "tcp", dst)
	if act != floodDrop {
		t.Fatalf("hit 17: got %v, want floodDrop", act)
	}
	if got := g.active.Load(); got != 1 {
		t.Fatalf("hit 17: active=%d, want 1", got)
	}
}

func TestFloodGateWindowExpiry(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	dst := netip.MustParseAddrPort("198.51.100.10:443")

	for i := 0; i < defaultFloodTripThreshold; i++ {
		act := g.recordBlock("10042", "tcp", dst)
		if act != floodPass {
			t.Fatalf("window 1 hit %d: got %v, want floodPass", i+1, act)
		}
	}

	clk.Advance(defaultFloodWindow + time.Millisecond)

	for i := 0; i < defaultFloodTripThreshold; i++ {
		act := g.recordBlock("10042", "tcp", dst)
		if act != floodPass {
			t.Fatalf("window 2 hit %d: got %v, want floodPass", i+1, act)
		}
	}
	if got := g.active.Load(); got != 0 {
		t.Fatalf("active=%d, want 0 after reset window", got)
	}
}

func TestFloodGateSlidingWindowStraddle(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	dst := netip.MustParseAddrPort("198.51.100.11:443")

	// 1 hit at t=0.
	if act := g.recordBlock("10042", "tcp", dst); act != floodPass {
		t.Fatalf("t=0 hit 1: got %v, want floodPass", act)
	}

	// 15 hits at t=7.9s (16 total in [0, 7.9s]).
	clk.Advance(7900 * time.Millisecond)
	for i := 0; i < 15; i++ {
		if act := g.recordBlock("10042", "tcp", dst); act != floodPass {
			t.Fatalf("t=7.9s hit %d: got %v, want floodPass", i+1, act)
		}
	}

	// Advance to t=8.1s: the t=0 hit falls out of the trailing 8s window.
	// 1st hit at t=8.1s makes 16 hits in trailing 8s -> floodPass.
	clk.Advance(200 * time.Millisecond)
	if act := g.recordBlock("10042", "tcp", dst); act != floodPass {
		t.Fatalf("t=8.1s hit 1: got %v, want floodPass (16 in trailing 8s)", act)
	}

	// 2nd hit at t=8.1s makes 17 hits in trailing 8s -> floodDrop.
	if act := g.recordBlock("10042", "tcp", dst); act != floodDrop {
		t.Fatalf("t=8.1s hit 2: got %v, want floodDrop (17 in trailing 8s)", act)
	}
	if got := g.active.Load(); got != 1 {
		t.Fatalf("active=%d, want 1", got)
	}
}

func TestFloodGateClearAllowedUntripped(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	dst := netip.MustParseAddrPort("198.51.100.12:443")

	for i := 0; i < defaultFloodTripThreshold; i++ {
		if act := g.recordBlock("10042", "tcp", dst); act != floodPass {
			t.Fatalf("hit %d: got %v, want floodPass", i+1, act)
		}
	}
	if got := g.active.Load(); got != 0 {
		t.Fatalf("active=%d, want 0 before trip", got)
	}

	g.clearAllowed("10042", "tcp", dst)
	if entries := g.stats(); entries != 0 {
		t.Fatalf("entries=%d, want 0 after clearing untripped entry", entries)
	}

	// Next blocked hit must start fresh at hit #1 and pass.
	if act := g.recordBlock("10042", "tcp", dst); act != floodPass {
		t.Fatalf("post-clear hit 1: got %v, want floodPass", act)
	}
}

func TestFloodGateRollingTTLAndRecovery(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	dst := netip.MustParseAddrPort("198.51.100.20:443")

	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10042", "tcp", dst)
	}
	if got := g.active.Load(); got != 1 {
		t.Fatalf("active=%d, want 1", got)
	}

	// Keep gate alive past initial TTL by sending traffic every 20s (< 30s gateTTL).
	for i := 0; i < 3; i++ {
		clk.Advance(20 * time.Second)
		if act := g.recordBlock("10042", "tcp", dst); act != floodDrop {
			t.Fatalf("step %d: got %v, want floodDrop while active", i, act)
		}
	}

	// Stay quiet past gateTTL; next hit recovers to floodPass and clears active.
	clk.Advance(defaultFloodGateTTL + time.Second)
	if act := g.recordBlock("10042", "tcp", dst); act != floodPass {
		t.Fatalf("after TTL recovery: got %v, want floodPass", act)
	}
	if got := g.active.Load(); got != 0 {
		t.Fatalf("active=%d, want 0 after TTL expiry", got)
	}
}

func TestFloodGateMultiUIDIsolation(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	dst := netip.MustParseAddrPort("203.0.113.5:443")

	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10001", "tcp", dst)
	}

	if actA := g.recordBlock("10001", "tcp", dst); actA != floodDrop {
		t.Fatalf("uid A got %v, want floodDrop", actA)
	}

	if actB := g.recordBlock("10002", "tcp", dst); actB != floodPass {
		t.Fatalf("uid B got %v, want floodPass (must be isolated from uid A)", actB)
	}
	if got := g.active.Load(); got != 1 {
		t.Fatalf("active=%d, want 1", got)
	}
}

func TestFloodGateClearAllowedTripped(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	dst := netip.MustParseAddrPort("198.51.100.54:443")
	mappedDst := netip.MustParseAddrPort("[::ffff:198.51.100.54]:443")

	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10042", "udp", dst)
	}
	if got := g.active.Load(); got != 1 {
		t.Fatalf("active=%d, want 1 before clearAllowed", got)
	}

	g.clearAllowed("10042", "udp", mappedDst)
	if got := g.active.Load(); got != 0 {
		t.Fatalf("active=%d, want 0 after clearAllowed", got)
	}
	if entries := g.stats(); entries != 0 {
		t.Fatalf("stats=%d, want 0", entries)
	}
}

func TestFloodGateBoundedLRUEviction(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)

	// Hammer > 2500 primary keys (including enough hits on the first 2100 to trip them).
	for i := 0; i < 2600; i++ {
		uid := strconv.Itoa(20000 + i)
		dst := netip.AddrPortFrom(
			netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}),
			443,
		)
		hits := 1
		if i < 2100 {
			hits = defaultFloodTripThreshold + 1
		}
		for h := 0; h < hits; h++ {
			g.recordBlock(uid, "tcp", dst)
		}
	}

	entries := g.stats()
	if entries > defaultFloodMaxEntries {
		t.Fatalf("entries=%d exceeds cap %d", entries, defaultFloodMaxEntries)
	}

	// Verify active counter equals actual count of tripped entries.
	g.mu.Lock()
	var actualActive int32
	for e := g.entryHead; e != nil; e = e.next {
		if e.tripped {
			actualActive++
		}
	}
	g.mu.Unlock()
	if got := g.active.Load(); got != actualActive {
		t.Fatalf("active=%d, actual tripped=%d", got, actualActive)
	}
}

func TestFloodGateConcurrentNoGoroutineLeak(t *testing.T) {
	before := runtime.NumGoroutine()
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)

	const workers = 8
	const perWorker = 500
	dst := netip.MustParseAddrPort("203.0.113.77:443")

	var dropped atomic.Uint64
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				if g.recordBlock("10042", "tcp", dst) == floodDrop {
					dropped.Add(1)
				}
			}
		}()
	}
	wg.Wait()

	g.reset()

	wantDropped := uint64(workers*perWorker - defaultFloodTripThreshold)
	if got := dropped.Load(); got != wantDropped {
		t.Fatalf("dropped=%d, want %d", got, wantDropped)
	}
	if got := g.active.Load(); got != 0 {
		t.Fatalf("active=%d, want 0 after reset", got)
	}
	deadline := time.Now().Add(500 * time.Millisecond)
	var after int
	for {
		after = runtime.NumGoroutine()
		if after <= before {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine leak: before=%d after=%d", before, after)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestFloodGateClockSampledUnderLock(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	cur := base
	var g *floodGate
	cfg := defaultFloodGateConfig()
	cfg.tripThreshold = 2
	cfg.now = func() time.Time {
		if g != nil && g.mu.TryLock() {
			g.mu.Unlock()
			t.Error("g.now() called without holding g.mu")
		}
		return cur
	}
	g = newFloodGate(cfg)

	dst := netip.MustParseAddrPort("203.0.113.151:443")

	// Verify monotonic ordered arrivals keep sliding window accurate.
	if act := g.recordBlock("10001", "tcp", dst); act != floodPass {
		t.Fatalf("hit 1 got %v, want floodPass", act)
	}
	cur = base.Add(100 * time.Millisecond)
	if act := g.recordBlock("10001", "tcp", dst); act != floodPass {
		t.Fatalf("hit 2 got %v, want floodPass", act)
	}
	cur = base.Add(defaultFloodWindow + 50*time.Millisecond)
	if act := g.recordBlock("10001", "tcp", dst); act != floodPass {
		t.Fatalf("hit 3 after window expiry got %v, want floodPass", act)
	}
}

func BenchmarkFloodGate_TCPTrippedHotDrop(b *testing.B) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	dst := netip.MustParseAddrPort("203.0.113.1:443")

	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10042", "tcp", dst)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if act := g.recordBlock("10042", "tcp", dst); act != floodDrop {
			b.Fatal("expected floodDrop")
		}
	}
}

func BenchmarkFloodGate_RandomDstEviction(b *testing.B) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dst := netip.AddrPortFrom(
			netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}),
			uint16(1024+(i&0x3fff)),
		)
		g.recordBlock("10042", "tcp", dst)
	}
}

func BenchmarkFloodGate_ParallelMultiUID(b *testing.B) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	uids := []string{"10001", "10002", "10003", "10004", "10005", "10006", "10007", "10008"}
	dst := netip.MustParseAddrPort("203.0.113.8:443")

	for _, uid := range uids {
		for i := 0; i < defaultFloodTripThreshold+1; i++ {
			g.recordBlock(uid, "tcp", dst)
		}
	}

	var idx atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		uid := uids[idx.Add(1)%uint64(len(uids))]
		for pb.Next() {
			if act := g.recordBlock(uid, "tcp", dst); act != floodDrop {
				b.Fatal("expected floodDrop")
			}
		}
	})
}
