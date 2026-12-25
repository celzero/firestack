// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package intra

import (
	"errors"
	"net/netip"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var errTestBlocked = errors.New("connection blocked")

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
	src := netip.MustParseAddrPort("10.111.222.1:40001")
	dst := netip.MustParseAddrPort("[2001:db8::1]:443")

	for i := 1; i <= defaultFloodTripThreshold; i++ {
		act, sum := g.recordBlock("10042", "tcp", src, dst, "cid-1", errTestBlocked)
		if act != floodPass {
			t.Fatalf("hit %d: got %v, want floodPass", i, act)
		}
		if sum != nil {
			t.Fatalf("hit %d: unexpected summary %+v", i, sum)
		}
		if got := g.active.Load(); got != 0 {
			t.Fatalf("hit %d: active=%d, want 0", i, got)
		}
	}

	act, sum := g.recordBlock("10042", "tcp", src, dst, "cid-17", errTestBlocked)
	if act != floodDrop {
		t.Fatalf("hit 17: got %v, want floodDrop", act)
	}
	if sum != nil {
		t.Fatalf("hit 17: unexpected summary %+v", sum)
	}
	if got := g.active.Load(); got != 1 {
		t.Fatalf("hit 17: active=%d, want 1", got)
	}
}

func TestFloodGateWindowExpiry(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	src := netip.MustParseAddrPort("10.111.222.1:40002")
	dst := netip.MustParseAddrPort("198.51.100.10:443")

	for i := 0; i < defaultFloodTripThreshold; i++ {
		act, _ := g.recordBlock("10042", "tcp", src, dst, "cid", errTestBlocked)
		if act != floodPass {
			t.Fatalf("window 1 hit %d: got %v, want floodPass", i+1, act)
		}
	}

	clk.Advance(defaultFloodWindow + time.Millisecond)

	for i := 0; i < defaultFloodTripThreshold; i++ {
		act, _ := g.recordBlock("10042", "tcp", src, dst, "cid", errTestBlocked)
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
	src := netip.MustParseAddrPort("10.111.222.1:40009")
	dst := netip.MustParseAddrPort("198.51.100.11:443")

	// 1 hit at t=0.
	if act, _ := g.recordBlock("10042", "tcp", src, dst, "cid", errTestBlocked); act != floodPass {
		t.Fatalf("t=0 hit 1: got %v, want floodPass", act)
	}

	// 15 hits at t=7.9s (16 total in [0, 7.9s]).
	clk.Advance(7900 * time.Millisecond)
	for i := 0; i < 15; i++ {
		if act, _ := g.recordBlock("10042", "tcp", src, dst, "cid", errTestBlocked); act != floodPass {
			t.Fatalf("t=7.9s hit %d: got %v, want floodPass", i+1, act)
		}
	}

	// Advance to t=8.1s: the t=0 hit falls out of the trailing 8s window.
	// 1st hit at t=8.1s makes 16 hits in trailing 8s -> floodPass.
	clk.Advance(200 * time.Millisecond)
	if act, _ := g.recordBlock("10042", "tcp", src, dst, "cid", errTestBlocked); act != floodPass {
		t.Fatalf("t=8.1s hit 1: got %v, want floodPass (16 in trailing 8s)", act)
	}

	// 2nd hit at t=8.1s makes 17 hits in trailing 8s -> floodDrop.
	if act, _ := g.recordBlock("10042", "tcp", src, dst, "cid", errTestBlocked); act != floodDrop {
		t.Fatalf("t=8.1s hit 2: got %v, want floodDrop (17 in trailing 8s)", act)
	}
	if got := g.active.Load(); got != 1 {
		t.Fatalf("active=%d, want 1", got)
	}
}

func TestFloodGateClearAllowedUntripped(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	src := netip.MustParseAddrPort("10.111.222.1:40010")
	dst := netip.MustParseAddrPort("198.51.100.12:443")

	for i := 0; i < defaultFloodTripThreshold; i++ {
		if act, _ := g.recordBlock("10042", "tcp", src, dst, "cid", errTestBlocked); act != floodPass {
			t.Fatalf("hit %d: got %v, want floodPass", i+1, act)
		}
	}
	if got := g.active.Load(); got != 0 {
		t.Fatalf("active=%d, want 0 before trip", got)
	}

	if sum := g.clearAllowed("10042", "tcp", src, dst); sum != nil {
		t.Fatalf("expected nil summary for untripped clearAllowed, got %+v", sum)
	}
	if entries, _ := g.stats(); entries != 0 {
		t.Fatalf("entries=%d, want 0 after clearing untripped entry", entries)
	}

	// Next blocked hit must start fresh at hit #1 and pass.
	if act, _ := g.recordBlock("10042", "tcp", src, dst, "cid", errTestBlocked); act != floodPass {
		t.Fatalf("post-clear hit 1: got %v, want floodPass", act)
	}
}

func TestFloodGateContestedDstAllowThenTrip(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	srcA := netip.MustParseAddrPort("10.111.222.1:41011")
	srcB := netip.MustParseAddrPort("10.111.222.1:41012")
	dst := netip.MustParseAddrPort("203.0.113.89:443")

	// UID B is allowed FIRST (before UID A trips, while active == 0).
	g.clearAllowed("10002", "tcp", srcB, dst)

	// Now UID A trips the same (proto, srcAddr, dst).
	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10001", "tcp", srcA, dst, "cid-a", errTestBlocked)
	}
	if dropped, _ := g.checkIngress("tcp", srcB, dst); dropped {
		t.Fatal("allow->trip contested destination must not populate ingress entry")
	}
	if dropped, _ := g.checkIngress("tcp", srcA, dst); dropped {
		t.Fatal("allow->trip contested destination must stay uncached while contested")
	}
	if act, _ := g.recordBlock("10001", "tcp", srcA, dst, "cid-a", errTestBlocked); act != floodDrop {
		t.Fatalf("uid A got %v, want floodDrop", act)
	}

	// After contested TTL expires, re-tripping UID A populates ingress again.
	clk.Advance(defaultFloodGateTTL)
	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10001", "tcp", srcA, dst, "cid-a", errTestBlocked)
	}
	if dropped, _ := g.checkIngress("tcp", srcA, dst); !dropped {
		t.Fatal("expected ingress allowed again after contested TTL expired")
	}
}

func TestFloodGateRollingTTLAndRecovery(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	src := netip.MustParseAddrPort("10.111.222.1:40003")
	dst := netip.MustParseAddrPort("198.51.100.20:443")

	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10042", "tcp", src, dst, "cid", errTestBlocked)
	}
	if got := g.active.Load(); got != 1 {
		t.Fatalf("active=%d, want 1", got)
	}

	// Keep gate alive past initial TTL by sending traffic every 20s (< 30s gateTTL).
	// Each 20s step also crosses the 15s summaryInterval and emits a summary.
	for i := 0; i < 3; i++ {
		clk.Advance(20 * time.Second)
		act, sum := g.recordBlock("10042", "tcp", src, dst, "cid", errTestBlocked)
		if act != floodDrop {
			t.Fatalf("step %d: got %v, want floodDrop while active", i, act)
		}
		if sum == nil || sum.Suppressed == 0 {
			t.Fatalf("step %d: expected periodic summary, got %+v", i, sum)
		}
	}

	// Record one more drop inside summaryInterval so it stays pending until TTL expiry.
	clk.Advance(time.Second)
	if act, sum := g.recordBlock("10042", "tcp", src, dst, "cid", errTestBlocked); act != floodDrop || sum != nil {
		t.Fatalf("pending drop: got act=%v sum=%+v, want floodDrop and nil summary", act, sum)
	}

	// Stay quiet past gateTTL; next hit recovers to floodPass, flushes pending drop, and clears active.
	clk.Advance(defaultFloodGateTTL + time.Second)
	act, flushed := g.recordBlock("10042", "tcp", src, dst, "cid", errTestBlocked)
	if act != floodPass {
		t.Fatalf("after TTL recovery: got %v, want floodPass", act)
	}
	if flushed == nil || flushed.Suppressed != 1 {
		t.Fatalf("expected pending summary with Suppressed=1 on TTL expiry, got %+v", flushed)
	}
	if got := g.active.Load(); got != 0 {
		t.Fatalf("active=%d, want 0 after TTL expiry", got)
	}
}

func TestFloodGateMultiUIDIsolation(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	srcA := netip.MustParseAddrPort("10.111.222.1:41000")
	srcB := netip.MustParseAddrPort("10.111.222.1:41001")
	dst := netip.MustParseAddrPort("203.0.113.5:443")

	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10001", "tcp", srcA, dst, "cid-a", errTestBlocked)
	}

	actA, _ := g.recordBlock("10001", "tcp", srcA, dst, "cid-a", errTestBlocked)
	if actA != floodDrop {
		t.Fatalf("uid A got %v, want floodDrop", actA)
	}

	actB, _ := g.recordBlock("10002", "tcp", srcB, dst, "cid-b", errTestBlocked)
	if actB != floodPass {
		t.Fatalf("uid B got %v, want floodPass (must be isolated from uid A)", actB)
	}
	if got := g.active.Load(); got != 1 {
		t.Fatalf("active=%d, want 1", got)
	}
}

func TestFloodGateIngressFixedTTL(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	src := netip.MustParseAddrPort("10.111.222.1:53000")
	dst := netip.MustParseAddrPort("198.51.100.53:443")
	mappedDst := netip.MustParseAddrPort("[::ffff:198.51.100.53]:443")

	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10042", "udp", src, dst, "cid-udp", errTestBlocked)
	}

	// Verify fast-path hits immediately (including IPv4-in-IPv6 unmapping).
	for sec := 0; sec < 5; sec++ {
		dropped, _ := g.checkIngress("udp", src, mappedDst)
		if !dropped {
			t.Fatalf("sec %d: expected ingress drop", sec)
		}
		// Constant blocked calls must not extend the fixed 5s ingress TTL.
		g.recordBlock("10042", "udp", src, dst, "cid-udp", errTestBlocked)
		clk.Advance(time.Second)
	}

	// At exactly +5s the fixed ingress entry must expire for re-validation.
	dropped, _ := g.checkIngress("udp", src, dst)
	if dropped {
		t.Fatal("expected ingress entry to expire at fixed 5s TTL")
	}
	// Primary entry remains tripped for its rolling 30s TTL.
	if got := g.active.Load(); got != 1 {
		t.Fatalf("active=%d, want 1", got)
	}
}

func TestFloodGateIngressPortAgnostic(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	srcIP := netip.MustParseAddr("10.111.222.1")
	tripSrc := netip.AddrPortFrom(srcIP, 40001)
	dst := netip.MustParseAddrPort("203.0.113.44:443")

	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10042", "tcp", tripSrc, dst, "cid-port", errTestBlocked)
	}

	for port := uint16(40002); port <= 40050; port++ {
		src := netip.AddrPortFrom(srcIP, port)
		allocs := testing.AllocsPerRun(20, func() {
			dropped, _ := g.checkIngress("tcp", src, dst)
			if !dropped {
				t.Fatalf("port %d: expected port-agnostic ingress drop", port)
			}
		})
		if allocs != 0 {
			t.Fatalf("port %d: got %v allocs/op, want 0", port, allocs)
		}
	}

	// Ensure fixed 5s TTL expires port-agnostic entries.
	clk.Advance(defaultFloodIngressTTL)
	if dropped, _ := g.checkIngress("tcp", netip.AddrPortFrom(srcIP, 49999), dst); dropped {
		t.Fatal("expected port-agnostic ingress entry to expire at 5s")
	}
}

func TestFloodGateContestedDstMultiUID(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	srcA := netip.MustParseAddrPort("10.111.222.1:41001")
	srcB := netip.MustParseAddrPort("10.111.222.1:41002")
	dst := netip.MustParseAddrPort("203.0.113.88:443")

	// UID A trips the destination and populates ingress.
	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10001", "tcp", srcA, dst, "cid-a", errTestBlocked)
	}
	if dropped, _ := g.checkIngress("tcp", srcB, dst); !dropped {
		t.Fatal("expected ingress active before UID B clearAllowed")
	}

	// UID B is allowed to the same destination: ingress must be cleared and marked contested.
	g.clearAllowed("10002", "tcp", srcB, dst)
	if dropped, _ := g.checkIngress("tcp", srcB, dst); dropped {
		t.Fatal("expected ingress cleared after UID B clearAllowed")
	}

	// Subsequent blocked hit from UID A stays floodDrop, but must NOT re-insert ingress.
	act, _ := g.recordBlock("10001", "tcp", srcA, dst, "cid-a", errTestBlocked)
	if act != floodDrop {
		t.Fatalf("uid A got %v, want floodDrop", act)
	}
	if dropped, _ := g.checkIngress("tcp", srcB, dst); dropped {
		t.Fatal("contested destination must not re-insert ingress entry")
	}
	if dropped, _ := g.checkIngress("tcp", srcA, dst); dropped {
		t.Fatal("contested destination must remain uncached at ingress while contested")
	}

	// Once contested TTL expires, UID A can populate ingress again.
	clk.Advance(defaultFloodGateTTL)
	// Re-trip UID A (previous tripped entry expired at the same boundary).
	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10001", "tcp", srcA, dst, "cid-a", errTestBlocked)
	}
	if dropped, _ := g.checkIngress("tcp", srcA, dst); !dropped {
		t.Fatal("expected ingress allowed again after contested TTL expired")
	}
}

func TestFloodGateClearAllowed(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	src := netip.MustParseAddrPort("10.111.222.1:54000")
	dst := netip.MustParseAddrPort("198.51.100.54:443")

	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10042", "udp", src, dst, "cid-clear", errTestBlocked)
	}
	if dropped, _ := g.checkIngress("udp", src, dst); !dropped {
		t.Fatal("expected ingress fast-path active before clearAllowed")
	}

	flushed := g.clearAllowed("10042", "udp", src, dst)
	// Hit #17 sets suppressed=1 and checkIngress above increments it to 2.
	if flushed == nil || flushed.Suppressed != 2 {
		t.Fatalf("expected pending summary with Suppressed=2 on clearAllowed, got %+v", flushed)
	}

	if got := g.active.Load(); got != 0 {
		t.Fatalf("active=%d, want 0 after clearAllowed", got)
	}
	if dropped, _ := g.checkIngress("udp", src, dst); dropped {
		t.Fatal("expected ingress cleared after clearAllowed")
	}
	entries, ingress := g.stats()
	if entries != 0 || ingress != 0 {
		t.Fatalf("stats=(%d,%d), want (0,0)", entries, ingress)
	}
}

func TestFloodGateCoalescedSummaryAccuracy(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	src := netip.MustParseAddrPort("10.111.222.1:55000")
	dst := netip.MustParseAddrPort("203.0.113.99:443")

	// First 16 hits pass.
	for i := 0; i < defaultFloodTripThreshold; i++ {
		act, _ := g.recordBlock("10042", "tcp", src, dst, "cid-sum", errTestBlocked)
		if act != floodPass {
			t.Fatalf("hit %d unexpectedly dropped", i+1)
		}
	}

	const totalDropped = 1234
	var accounted uint64
	for i := 0; i < totalDropped; i++ {
		if i > 0 && i%100 == 0 {
			clk.Advance(5 * time.Second)
		}
		act, sum := g.recordBlock("10042", "tcp", src, dst, "cid-sum", errTestBlocked)
		if act != floodDrop {
			t.Fatalf("drop %d: got %v, want floodDrop", i, act)
		}
		if sum != nil {
			if sum.Source != src.Addr().String() || sum.Target != dst.Addr().String() {
				t.Fatalf("summary endpoints=(%q,%q), want bare IPs (%q,%q)", sum.Source, sum.Target, src.Addr().String(), dst.Addr().String())
			}
			accounted += sum.Suppressed
			if msg := formatCoalescedMsg(sum.Err, sum.Suppressed); msg == "" {
				t.Fatal("formatCoalescedMsg returned empty string")
			}
		}
	}

	for _, sum := range g.flush() {
		accounted += sum.Suppressed
	}
	if got := g.reset(); len(got) != 0 {
		t.Fatalf("expected no remaining summaries on reset after flush, got %d", len(got))
	}
	if accounted != totalDropped {
		t.Fatalf("accounted suppressed=%d, want %d", accounted, totalDropped)
	}

	// Verify formatCoalescedMsg with nil error.
	if got, want := formatCoalescedMsg(nil, 42), "blocked (suppressed 42 repeats)"; got != want {
		t.Fatalf("formatCoalescedMsg(nil, 42) = %q, want %q", got, want)
	}
}

func TestFloodGateBoundedLRUEviction(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)

	// Hammer > 2500 primary keys (including enough hits on the first 2100 to trip them).
	for i := 0; i < 2600; i++ {
		uid := strconv.Itoa(20000 + i)
		src := netip.MustParseAddrPort("10.111.222.1:30000")
		dst := netip.AddrPortFrom(
			netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}),
			443,
		)
		hits := 1
		if i < 2100 {
			hits = defaultFloodTripThreshold + 1
		}
		for h := 0; h < hits; h++ {
			g.recordBlock(uid, "tcp", src, dst, "cid-lru", errTestBlocked)
		}
	}

	// Hammer > 5000 ingress keys via one tripped primary entry with distinct src IPs.
	floodDst := netip.MustParseAddrPort("203.0.113.200:443")
	for h := 0; h < defaultFloodTripThreshold+1; h++ {
		g.recordBlock("99999", "udp", netip.MustParseAddrPort("10.111.222.1:1000"), floodDst, "cid-ing", errTestBlocked)
	}
	for i := 1; i <= 5200; i++ {
		src := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 111, byte(i >> 8), byte(i)}), 10000)
		g.recordBlock("99999", "udp", src, floodDst, "cid-ing", errTestBlocked)
	}

	entries, ingress := g.stats()
	if entries > defaultFloodMaxEntries {
		t.Fatalf("entries=%d exceeds cap %d", entries, defaultFloodMaxEntries)
	}
	if ingress > defaultFloodMaxIngress {
		t.Fatalf("ingress=%d exceeds cap %d", ingress, defaultFloodMaxIngress)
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
	src := netip.MustParseAddrPort("10.111.222.1:45000")
	dst := netip.MustParseAddrPort("203.0.113.77:443")

	var dropped atomic.Uint64
	var accounted atomic.Uint64
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				act, sum := g.recordBlock("10042", "tcp", src, dst, "cid-conc", errTestBlocked)
				if act == floodDrop {
					dropped.Add(1)
				}
				if sum != nil {
					accounted.Add(sum.Suppressed)
				}
			}
		}()
	}
	wg.Wait()

	for _, sum := range g.reset() {
		accounted.Add(sum.Suppressed)
	}

	wantDropped := uint64(workers*perWorker - defaultFloodTripThreshold)
	if got := dropped.Load(); got != wantDropped {
		t.Fatalf("dropped=%d, want %d", got, wantDropped)
	}
	if got := accounted.Load(); got != wantDropped {
		t.Fatalf("accounted=%d, want %d", got, wantDropped)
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

func TestFloodGateContestedOverflowDisablesIngress(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	cfg := defaultFloodGateConfig()
	cfg.now = clk.Now
	cfg.maxIngress = 4
	g := newFloodGate(cfg)

	srcA := netip.MustParseAddrPort("10.111.222.1:42001")
	srcB := netip.MustParseAddrPort("10.111.222.1:42002")
	dst := netip.MustParseAddrPort("203.0.113.150:443")

	// UID A trips dst and UID B allows dst, creating a contested mark for dst.
	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10001", "tcp", srcA, dst, "cid-a", errTestBlocked)
	}
	g.clearAllowed("10002", "tcp", srcB, dst)

	// Normal unrelated allowed flows overflow g.contested past maxIngress.
	for i := 0; i < cfg.maxIngress+4; i++ {
		otherDst := netip.AddrPortFrom(
			netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}),
			443,
		)
		g.clearAllowed("10099", "tcp", srcB, otherDst)
	}

	g.mu.Lock()
	contestedLen := len(g.contested)
	disabledUntil := g.ingressDisabledUntil
	g.mu.Unlock()
	if contestedLen > cfg.maxIngress {
		t.Fatalf("contested len=%d exceeds maxIngress=%d", contestedLen, cfg.maxIngress)
	}
	if disabledUntil == 0 {
		t.Fatal("expected ingressDisabledUntil to be set after live contested eviction")
	}

	// Re-blocking dst from UID A must still drop at recordBlock, but must NOT
	// re-enable ingress caching before the evicted protection would have expired.
	if act, _ := g.recordBlock("10001", "tcp", srcA, dst, "cid-a", errTestBlocked); act != floodDrop {
		t.Fatalf("uid A got %v, want floodDrop", act)
	}
	if dropped, _ := g.checkIngress("tcp", srcB, dst); dropped {
		t.Fatal("checkIngress must not drop UID B while contested overflow protection is active")
	}

	// Once the discarded protection expiry passes, ingress caching resumes.
	clk.Advance(defaultFloodGateTTL + time.Second)
	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10001", "tcp", srcA, dst, "cid-a", errTestBlocked)
	}
	if dropped, _ := g.checkIngress("tcp", srcA, dst); !dropped {
		t.Fatal("expected ingress caching to resume after overflow protection expired")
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

	src := netip.MustParseAddrPort("10.111.222.1:43001")
	dst := netip.MustParseAddrPort("203.0.113.151:443")

	// Verify monotonic ordered arrivals keep sliding window accurate.
	if act, _ := g.recordBlock("10001", "tcp", src, dst, "cid-1", errTestBlocked); act != floodPass {
		t.Fatalf("hit 1 got %v, want floodPass", act)
	}
	cur = base.Add(100 * time.Millisecond)
	if act, _ := g.recordBlock("10001", "tcp", src, dst, "cid-2", errTestBlocked); act != floodPass {
		t.Fatalf("hit 2 got %v, want floodPass", act)
	}
	cur = base.Add(defaultFloodWindow + 50*time.Millisecond)
	if act, _ := g.recordBlock("10001", "tcp", src, dst, "cid-3", errTestBlocked); act != floodPass {
		t.Fatalf("hit 3 after window expiry got %v, want floodPass", act)
	}

	// Verify g.now() is invoked only while g.mu is held across locked methods.
	var calls atomic.Int32
	cfg2 := defaultFloodGateConfig()
	cfg2.tripThreshold = 1
	g2 := newFloodGate(cfg2)
	g2.cfg.now = func() time.Time {
		if g2.mu.TryLock() {
			g2.mu.Unlock()
			t.Error("g.now() called without holding g.mu")
		}
		calls.Add(1)
		return base
	}
	g2.recordBlock("10001", "tcp", src, dst, "cid", errTestBlocked)
	g2.recordBlock("10001", "tcp", src, dst, "cid", errTestBlocked) // trips active > 0
	g2.checkIngress("tcp", src, dst)
	g2.clearAllowed("10001", "tcp", src, dst)
	g2.flush()
	g2.reset()
	if calls.Load() < 5 {
		t.Fatalf("expected g.now() calls across locked methods, got %d", calls.Load())
	}
}

func TestFloodGateUpsertIngressIgnoresInvalidEndpoints(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	validSrc := netip.MustParseAddrPort("10.111.222.1:44001")
	validDst := netip.MustParseAddrPort("203.0.113.160:443")
	var zero netip.AddrPort
	portOnly := netip.AddrPortFrom(netip.Addr{}, 443)

	cases := []struct {
		name string
		src  netip.AddrPort
		dst  netip.AddrPort
	}{
		{name: "zero src", src: zero, dst: validDst},
		{name: "invalid src addr with port", src: portOnly, dst: validDst},
		{name: "zero dst", src: validSrc, dst: zero},
		{name: "invalid dst addr with port", src: validSrc, dst: portOnly},
		{name: "both zero", src: zero, dst: zero},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g.reset()
			var lastAct floodAction
			for i := 0; i < defaultFloodTripThreshold+2; i++ {
				lastAct, _ = g.recordBlock("10001", "tcp", tc.src, tc.dst, "cid-inv", errTestBlocked)
			}
			if lastAct != floodDrop {
				t.Fatalf("expected primary gate to trip (floodDrop), got %v", lastAct)
			}
			if _, ingress := g.stats(); ingress != 0 {
				t.Fatalf("expected ingress table empty for %s, got %d", tc.name, ingress)
			}
			if dropped, _ := g.checkIngress("tcp", tc.src, tc.dst); dropped {
				t.Fatalf("checkIngress must not drop for %s", tc.name)
			}
		})
	}
}

func TestFloodGateIngressOwnerChangePreservesExpiry(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	srcA := netip.MustParseAddrPort("10.111.222.1:46001")
	srcB := netip.MustParseAddrPort("10.111.222.1:46002")
	dst := netip.MustParseAddrPort("203.0.113.170:443")

	// UID A trips at t=0, setting fixed ingress expiresAt = t+5s.
	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10001", "tcp", srcA, dst, "cid-a", errTestBlocked)
	}
	origExpiry := clk.Now().Add(defaultFloodIngressTTL)

	// At t=4s, UID B trips the same (proto, srcAddr, dst) tuple and takes ownership.
	clk.Advance(4 * time.Second)
	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10002", "tcp", srcB, dst, "cid-b", errTestBlocked)
	}

	ik := ingressKey{proto: "tcp", srcAddr: srcA.Addr(), dst: dst}
	g.mu.Lock()
	ie, ok := g.ingress[ik]
	var gotOwner string
	var gotExpiry time.Time
	if ok {
		gotOwner = ie.ownerUID
		gotExpiry = ie.expiresAt
	}
	g.mu.Unlock()
	if !ok {
		t.Fatal("expected ingress entry to remain present after owner replacement")
	}
	if gotOwner != "10002" {
		t.Fatalf("ownerUID=%q, want 10002", gotOwner)
	}
	if !gotExpiry.Equal(origExpiry) {
		t.Fatalf("expiresAt=%v, want original %v (must not extend on owner change)", gotExpiry, origExpiry)
	}

	// At t=5s (original deadline), checkIngress must expire and force revalidation.
	clk.Advance(time.Second)
	if dropped, _ := g.checkIngress("tcp", srcB, dst); dropped {
		t.Fatal("expected ingress entry to expire at original fixed deadline t=5s")
	}

	// Re-tripping/blocking after expiry renews the ingress deadline from t=5s to t=10s.
	g.recordBlock("10002", "tcp", srcB, dst, "cid-b", errTestBlocked)
	if dropped, _ := g.checkIngress("tcp", srcB, dst); !dropped {
		t.Fatal("expected ingress entry to renew after original deadline expired")
	}
}

func TestFloodGateContestedDisabledShortCircuit(t *testing.T) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	cfg := defaultFloodGateConfig()
	cfg.now = clk.Now
	cfg.maxIngress = 4
	g := newFloodGate(cfg)

	srcA := netip.MustParseAddrPort("10.111.222.1:47001")
	srcB := netip.MustParseAddrPort("10.111.222.1:47002")

	// Fill g.contested to maxIngress+1 at t=0 to trigger overflow disable (until t+30s).
	for i := 0; i < cfg.maxIngress+1; i++ {
		d := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}), 443)
		g.clearAllowed("10099", "tcp", srcB, d)
	}

	// Advance to t=10s while ingress caching is still disabled.
	clk.Advance(10 * time.Second)
	extraDst := netip.MustParseAddrPort("198.51.100.250:443")
	extraKey := ingressKey{proto: "tcp", srcAddr: srcB.Addr(), dst: extraDst}
	g.clearAllowed("10099", "tcp", srcB, extraDst)

	wantDisabledUntil := clk.Now().Add(defaultFloodGateTTL).UnixNano()
	g.mu.Lock()
	_, inserted := g.contested[extraKey]
	gotLen := len(g.contested)
	gotDisabledUntil := g.ingressDisabledUntil
	g.mu.Unlock()

	if inserted {
		t.Fatal("expected markContestedLocked to skip insertion while ingressDisabledUntil is active")
	}
	if gotLen > cfg.maxIngress {
		t.Fatalf("contested len=%d exceeds maxIngress=%d", gotLen, cfg.maxIngress)
	}
	if gotDisabledUntil != wantDisabledUntil {
		t.Fatalf("ingressDisabledUntil=%d, want %d (extended to cover new tuple)", gotDisabledUntil, wantDisabledUntil)
	}

	// Past original t=30s (at t=31s), the extended window must still block ingress caching.
	clk.Advance(21 * time.Second)
	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10001", "tcp", srcA, extraDst, "cid-extra", errTestBlocked)
	}
	if dropped, _ := g.checkIngress("tcp", srcB, extraDst); dropped {
		t.Fatal("expected ingress caching to remain disabled until extended window expires")
	}

	// Once extended window expires at t=40s, ingress caching resumes.
	clk.Advance(9 * time.Second)
	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10001", "tcp", srcA, extraDst, "cid-extra", errTestBlocked)
	}
	if dropped, _ := g.checkIngress("tcp", srcA, extraDst); !dropped {
		t.Fatal("expected ingress caching to resume after extended disabled window expired")
	}
}

func BenchmarkFloodGate_TCPTrippedHotDrop(b *testing.B) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	src := netip.MustParseAddrPort("10.111.222.1:50000")
	dst := netip.MustParseAddrPort("203.0.113.1:443")

	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10042", "tcp", src, dst, "cid-bench", errTestBlocked)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		act, _ := g.recordBlock("10042", "tcp", src, dst, "cid-bench", errTestBlocked)
		if act != floodDrop {
			b.Fatal("expected floodDrop")
		}
	}
}

func BenchmarkFloodGate_UDPIngressFastPath(b *testing.B) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	src := netip.MustParseAddrPort("10.111.222.1:51000")
	dst := netip.MustParseAddrPort("203.0.113.2:443")

	for i := 0; i < defaultFloodTripThreshold+1; i++ {
		g.recordBlock("10042", "udp", src, dst, "cid-bench-udp", errTestBlocked)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dropped, _ := g.checkIngress("udp", src, dst)
		if !dropped {
			b.Fatal("expected ingress drop")
		}
	}
}

func BenchmarkFloodGate_RandomDstEviction(b *testing.B) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	src := netip.MustParseAddrPort("10.111.222.1:52000")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dst := netip.AddrPortFrom(
			netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}),
			uint16(1024+(i&0x3fff)),
		)
		g.recordBlock("10042", "tcp", src, dst, "cid-rand", errTestBlocked)
	}
}

func BenchmarkFloodGate_ParallelMultiUID(b *testing.B) {
	clk := newFakeClock(time.Unix(1_700_000_000, 0))
	g := newTestFloodGate(clk)
	uids := []string{"10001", "10002", "10003", "10004", "10005", "10006", "10007", "10008"}
	src := netip.MustParseAddrPort("10.111.222.1:53000")
	dst := netip.MustParseAddrPort("203.0.113.8:443")

	for _, uid := range uids {
		for i := 0; i < defaultFloodTripThreshold+1; i++ {
			g.recordBlock(uid, "tcp", src, dst, "cid-par", errTestBlocked)
		}
	}

	var idx atomic.Uint64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		uid := uids[idx.Add(1)%uint64(len(uids))]
		for pb.Next() {
			act, _ := g.recordBlock(uid, "tcp", src, dst, "cid-par", errTestBlocked)
			if act != floodDrop {
				b.Fatal("expected floodDrop")
			}
		}
	})
}
