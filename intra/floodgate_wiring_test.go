// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package intra

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/celzero/firestack/intra/dnsx"
	"github.com/celzero/firestack/intra/ipn"
	"github.com/celzero/firestack/intra/netstack"
	"github.com/celzero/firestack/intra/settings"
)

type fakeDropConn struct {
	dropped atomic.Int32
	closed  atomic.Int32
}

func (f *fakeDropConn) Drop()                           { f.dropped.Add(1) }
func (f *fakeDropConn) Close() error                    { f.closed.Add(1); return nil }
func (f *fakeDropConn) LocalAddr() net.Addr             { return nil }
func (f *fakeDropConn) SetDeadline(time.Time) error     { return nil }
func (f *fakeDropConn) SetReadDeadline(time.Time) error { return nil }
func (f *fakeDropConn) SetWriteDeadline(time.Time) error {
	return nil
}

type fakeCloseOnlyConn struct {
	closed atomic.Int32
}

func (f *fakeCloseOnlyConn) Close() error                    { f.closed.Add(1); return nil }
func (f *fakeCloseOnlyConn) LocalAddr() net.Addr             { return nil }
func (f *fakeCloseOnlyConn) SetDeadline(time.Time) error     { return nil }
func (f *fakeCloseOnlyConn) SetReadDeadline(time.Time) error { return nil }
func (f *fakeCloseOnlyConn) SetWriteDeadline(time.Time) error {
	return nil
}

type stubResolver struct {
	dnsx.Resolver
}

func (*stubResolver) Gateway() dnsx.Gateway             { return nil }
func (*stubResolver) IsDnsAddrPort(netip.AddrPort) bool { return false }
func (*stubResolver) IsNat64(string, netip.Addr) bool   { return false }
func (*stubResolver) X46(string, netip.Addr) netip.Addr { return netip.Addr{} }

type stubProxyProvider struct {
	ipn.ProxyProvider
	err error
}

func (s *stubProxyProvider) ProxyTo(string, netip.AddrPort, string, string, []string) (ipn.Proxy, error) {
	return nil, s.err
}

func (*stubProxyProvider) AutoActive() bool { return false }

type recordingListener struct {
	mu           sync.Mutex
	uid          string
	pid          atomic.Value // string
	preflowCalls atomic.Int32
	flowCalls    atomic.Int32
	summaries    []*FlowSummary
}

func newRecordingListener(uid, pid string) *recordingListener {
	l := &recordingListener{uid: uid}
	l.pid.Store(pid)
	return l
}

func (l *recordingListener) setPID(pid string) {
	l.pid.Store(pid)
}

func (l *recordingListener) Preflow(_, _ int32, _, _, _ string) *PreMark {
	l.preflowCalls.Add(1)
	return &PreMark{UID: l.uid}
}

func (l *recordingListener) Flow(_, _ int32, cid, _, _, _, _, _, _ string, _ bool) *Mark {
	l.flowCalls.Add(1)
	pid, _ := l.pid.Load().(string)
	return &Mark{
		PIDCSV: pid,
		CID:    cid,
		UID:    l.uid,
	}
}

func (l *recordingListener) Inflow(_, _ int32, cid, _, _ string) *Mark {
	return &Mark{PIDCSV: ipn.Block, CID: cid, UID: l.uid}
}

func (*recordingListener) Flowing(*Mark) {}

func (l *recordingListener) Postflow(s *FlowSummary) {
	if s == nil {
		return
	}
	l.mu.Lock()
	l.summaries = append(l.summaries, s)
	l.mu.Unlock()
}

func (l *recordingListener) waitSummaries(t *testing.T, want int) []*FlowSummary {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		l.mu.Lock()
		n := len(l.summaries)
		l.mu.Unlock()
		if n >= want {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]*FlowSummary, len(l.summaries))
	copy(out, l.summaries)
	return out
}

func (l *recordingListener) countSummaries() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.summaries)
}

func (l *recordingListener) clearSummaries() {
	l.mu.Lock()
	l.summaries = nil
	l.mu.Unlock()
}

func useFilterBlockMode(t *testing.T) {
	t.Helper()
	prev := settings.BlockMode.Swap(settings.BlockModeFilter)
	t.Cleanup(func() {
		settings.BlockMode.Store(prev)
	})
}

func newTestTCPHandler(t *testing.T, l FlowListener, fg *floodGate) *tcpHandler {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	h := &tcpHandler{
		baseHandler: newBaseHandler(ctx, dnsx.NetTypeTCP, &stubResolver{}, &stubProxyProvider{err: errors.New("no route")}, l),
		nat:         newTCPNat(),
	}
	h.fg = fg
	go h.processSummaries()
	t.Cleanup(func() {
		cancel()
		h.End()
	})
	return h
}

func newTestUDPHandler(t *testing.T, l FlowListener, fg *floodGate) *udpHandler {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	h := &udpHandler{
		baseHandler: newBaseHandler(ctx, dnsx.NetTypeUDP, &stubResolver{}, &stubProxyProvider{err: errors.New("no route")}, l),
		mux:         newMuxTable(),
	}
	h.fg = fg
	go h.processSummaries()
	t.Cleanup(func() {
		cancel()
		h.End()
	})
	return h
}

func TestSilentDropInterface(t *testing.T) {
	// Nil and typed-nil interfaces must be safely ignored.
	silentDrop(nil)
	var typedNil *fakeDropConn
	silentDrop(typedNil)

	// Connection implementing Drop() must invoke Drop() instead of Close().
	dc := &fakeDropConn{}
	silentDrop(dc)
	if dc.dropped.Load() != 1 || dc.closed.Load() != 0 {
		t.Fatalf("expected Drop()=1 Close()=0, got Drop()=%d Close()=%d", dc.dropped.Load(), dc.closed.Load())
	}

	// Connection without Drop() falls back to Close().
	cc := &fakeCloseOnlyConn{}
	silentDrop(cc)
	if cc.closed.Load() != 1 {
		t.Fatalf("expected Close()=1, got %d", cc.closed.Load())
	}
}

func TestTCPFloodGateFastFailToDrop(t *testing.T) {
	useFilterBlockMode(t)

	now := time.Unix(1700000000, 0)
	fg := newFloodGate(floodGateConfig{
		tripThreshold:   2,
		window:          8 * time.Second,
		gateTTL:         30 * time.Second,
		ingressTTL:      5 * time.Second,
		summaryInterval: 15 * time.Second,
		now:             func() time.Time { return now },
	})
	l := newRecordingListener("10042", ipn.Block)
	h := newTestTCPHandler(t, l, fg)

	src := netip.MustParseAddrPort("10.111.222.1:41000")
	dst := netip.MustParseAddrPort("198.51.100.10:443")

	// Hits 1 and 2 pass through with normal block summaries.
	for i := 0; i < 2; i++ {
		if open := h.Proxy(&netstack.GTCPConn{}, src, dst); open {
			t.Fatalf("hit %d: expected deny", i+1)
		}
	}
	smms := l.waitSummaries(t, 2)
	if len(smms) != 2 {
		t.Fatalf("expected 2 fast-fail summaries, got %d", len(smms))
	}
	for i, s := range smms {
		if s.PID != ipn.Block {
			t.Fatalf("summary %d: expected PID=%s, got %s", i, ipn.Block, s.PID)
		}
		if s.Msg != errTcpFirewalled.Error() {
			t.Fatalf("summary %d: expected msg=%q, got %q", i, errTcpFirewalled.Error(), s.Msg)
		}
	}

	// Hit 3 trips the gate -> silent drop, no immediate summary.
	if open := h.Proxy(&netstack.GTCPConn{}, src, dst); open {
		t.Fatalf("hit 3: expected deny")
	}
	// Hit 4 remains suppressed silently.
	if open := h.Proxy(&netstack.GTCPConn{}, src, dst); open {
		t.Fatalf("hit 4: expected deny")
	}
	time.Sleep(25 * time.Millisecond)
	if got := l.countSummaries(); got != 2 {
		t.Fatalf("expected suppressed drops to emit no extra summaries, got %d", got)
	}

	// Advance past summaryInterval; hit 5 emits the coalesced summary.
	now = now.Add(16 * time.Second)
	if open := h.Proxy(&netstack.GTCPConn{}, src, dst); open {
		t.Fatalf("hit 5: expected deny")
	}
	smms = l.waitSummaries(t, 3)
	if len(smms) != 3 {
		t.Fatalf("expected coalesced summary (total 3), got %d", len(smms))
	}
	last := smms[2]
	if last.PID != ipn.Block || !strings.Contains(last.Msg, "suppressed 3 repeats") {
		t.Fatalf("unexpected coalesced summary: PID=%s Msg=%q", last.PID, last.Msg)
	}

	// Reset flushes pending suppressed count cleanly.
	if open := h.Proxy(&netstack.GTCPConn{}, src, dst); open {
		t.Fatalf("hit 6: expected deny")
	}
	h.Reset()
	smms = l.waitSummaries(t, 4)
	if len(smms) != 4 || !strings.Contains(smms[3].Msg, "suppressed 1 repeats") {
		t.Fatalf("expected Reset flush summary, got %+v", smms)
	}
}

func TestTCPPreOnFlowIngressBlackhole(t *testing.T) {
	useFilterBlockMode(t)

	now := time.Unix(1700001500, 0)
	fg := newFloodGate(floodGateConfig{
		tripThreshold:   defaultFloodTripThreshold,
		window:          defaultFloodWindow,
		gateTTL:         defaultFloodGateTTL,
		ingressTTL:      defaultFloodIngressTTL,
		summaryInterval: defaultFloodSummaryInterval,
		now:             func() time.Time { return now },
	})
	l := newRecordingListener("10056", ipn.Block)
	h := newTestTCPHandler(t, l, fg)

	srcIP := netip.MustParseAddr("10.111.222.1")
	dst := netip.MustParseAddrPort("198.51.100.25:443")

	// Send 30 blocked TCP SYNs from rotating ephemeral source ports (40001..40030).
	// Hits 1..16 fast-fail and hit 17 trips the gate; hits 18..30 must be dropped
	// before onFlow() without invoking Flow (BlockModeFilter still verifies UID
	// via Preflow before dropping).
	for i := 0; i < 30; i++ {
		src := netip.AddrPortFrom(srcIP, uint16(40001+i))
		if open := h.Proxy(&netstack.GTCPConn{}, src, dst); open {
			t.Fatalf("hit %d: expected deny", i+1)
		}
	}

	wantCalls := int32(defaultFloodTripThreshold + 1)
	// In BlockModeFilter, UID is verified via Preflow before dropping so another
	// UID sharing the same src IP is never dropped; Flow() must still be skipped.
	if got := l.flowCalls.Load(); got != wantCalls {
		t.Fatalf("Flow calls=%d, want %d", got, wantCalls)
	}
	// Only hits 1..16 emit fast-fail summaries.
	smms := l.waitSummaries(t, defaultFloodTripThreshold)
	time.Sleep(25 * time.Millisecond)
	if got := l.countSummaries(); got != defaultFloodTripThreshold || len(smms) != defaultFloodTripThreshold {
		t.Fatalf("summaries=%d, want %d", got, defaultFloodTripThreshold)
	}

	// After the fixed 5s ingressTTL expires, the next SYN re-validates through onFlow().
	now = now.Add(defaultFloodIngressTTL)
	h.Proxy(&netstack.GTCPConn{}, netip.AddrPortFrom(srcIP, 40031), dst)
	if got := l.flowCalls.Load(); got != wantCalls+1 {
		t.Fatalf("after ingressTTL: Flow calls=%d, want %d", got, wantCalls+1)
	}
}

func TestUDPPreOnFlowIngressBlackhole(t *testing.T) {
	useFilterBlockMode(t)

	now := time.Unix(1700001000, 0)
	fg := newFloodGate(floodGateConfig{
		tripThreshold:   2,
		window:          8 * time.Second,
		gateTTL:         30 * time.Second,
		ingressTTL:      5 * time.Second,
		summaryInterval: 15 * time.Second,
		now:             func() time.Time { return now },
	})
	l := newRecordingListener("10055", ipn.Block)
	h := newTestUDPHandler(t, l, fg)

	src := netip.MustParseAddrPort("10.111.222.1:52000")
	dst := netip.MustParseAddrPort("198.51.100.20:443")

	// Hits 1..3 run onFlow(); hit 3 trips the gate and populates ingress cache.
	for i := 0; i < 3; i++ {
		pc, smm, err := h.Connect(nil, src, dst, nil)
		if pc != nil || smm != nil || err != nil {
			t.Fatalf("hit %d: expected (nil, nil, nil), got (%v, %v, %v)", i+1, pc, smm, err)
		}
	}
	if calls := l.flowCalls.Load(); calls != 3 {
		t.Fatalf("expected 3 Flow() calls to trip gate, got %d", calls)
	}

	// Hits 4 and 5 hit the pre-onFlow ingress blackhole.
	now = now.Add(2 * time.Second)
	for i := 0; i < 2; i++ {
		pc, smm, err := h.Connect(nil, src, dst, nil)
		if pc != nil || smm != nil || err != nil {
			t.Fatalf("cached hit %d: expected (nil, nil, nil), got (%v, %v, %v)", i+1, pc, smm, err)
		}
	}
	if calls := l.flowCalls.Load(); calls != 3 {
		t.Fatalf("expected Flow() NOT to be called while cached, got %d", calls)
	}

	// After ingressTTL expires, Connect re-validates through onFlow().
	now = now.Add(4 * time.Second)
	_, _, _ = h.Connect(nil, src, dst, nil)
	if calls := l.flowCalls.Load(); calls != 4 {
		t.Fatalf("expected Flow() re-validation after ingressTTL, got %d", calls)
	}
}

func TestUDPBlockSingleSummary(t *testing.T) {
	useFilterBlockMode(t)

	fg := newFloodGate(floodGateConfig{
		tripThreshold:   16,
		window:          8 * time.Second,
		gateTTL:         30 * time.Second,
		ingressTTL:      5 * time.Second,
		summaryInterval: 15 * time.Second,
	})
	l := newRecordingListener("10066", ipn.Block)
	h := newTestUDPHandler(t, l, fg)

	src := netip.MustParseAddrPort("10.111.222.1:53000")
	dst := netip.MustParseAddrPort("198.51.100.30:443")

	if ok := h.proxy(nil, src, dst, nil); !ok {
		t.Fatalf("expected blocked UDP proxy() to return ok=true")
	}
	smms := l.waitSummaries(t, 1)
	// Wait briefly to confirm no duplicate summary arrives.
	time.Sleep(50 * time.Millisecond)
	if got := l.countSummaries(); got != 1 {
		t.Fatalf("expected exactly 1 summary for blocked UDP flow, got %d", got)
	}
	if smms[0].PID != ipn.Block {
		t.Fatalf("expected PID=%s, got %s", ipn.Block, smms[0].PID)
	}
}

func TestFloodGateClearAllowedRecovery(t *testing.T) {
	useFilterBlockMode(t)

	t.Run("tcp", func(t *testing.T) {
		now := time.Unix(1700002000, 0)
		fg := newFloodGate(floodGateConfig{
			tripThreshold:   2,
			window:          8 * time.Second,
			gateTTL:         30 * time.Second,
			ingressTTL:      5 * time.Second,
			summaryInterval: 15 * time.Second,
			now:             func() time.Time { return now },
		})
		l := newRecordingListener("10077", ipn.Block)
		h := newTestTCPHandler(t, l, fg)
		src := netip.MustParseAddrPort("10.111.222.1:42000")
		dst := netip.MustParseAddrPort("198.51.100.40:443")

		// Trip gate (3 blocks).
		for i := 0; i < 3; i++ {
			h.Proxy(&netstack.GTCPConn{}, src, dst)
		}
		if entries, ingress := fg.stats(); entries != 1 || ingress != 1 {
			t.Fatalf("expected tripped gate (1,1), got (%d,%d)", entries, ingress)
		}

		// Flow becomes allowed; advance past fixed ingressTTL so TCP Proxy
		// re-validates through onFlow() and clearAllowed clears primary + ingress.
		l.setPID(ipn.Exit)
		now = now.Add(5 * time.Second)
		h.Proxy(&netstack.GTCPConn{}, src, dst)
		if entries, ingress := fg.stats(); entries != 0 || ingress != 0 {
			t.Fatalf("expected cleared gate (0,0) after allow, got (%d,%d)", entries, ingress)
		}

		// Switching back to block starts fresh at hit #1 (floodPass).
		// Wait for all 4 summaries before clearing: 2 fast-fail blocks,
		// 1 coalesced flush from clearAllowed, and 1 "no route" dial error
		// emitted asynchronously by the allowed Proxy() call.
		l.waitSummaries(t, 4)
		l.clearSummaries()
		l.setPID(ipn.Block)
		h.Proxy(&netstack.GTCPConn{}, src, dst)
		smms := l.waitSummaries(t, 1)
		if len(smms) != 1 || smms[0].Msg != errTcpFirewalled.Error() {
			t.Fatalf("expected fresh fast-fail summary after recovery, got %+v", smms)
		}
	})

	t.Run("udp", func(t *testing.T) {
		now := time.Unix(1700003000, 0)
		fg := newFloodGate(floodGateConfig{
			tripThreshold:   2,
			window:          8 * time.Second,
			gateTTL:         30 * time.Second,
			ingressTTL:      5 * time.Second,
			summaryInterval: 15 * time.Second,
			now:             func() time.Time { return now },
		})
		l := newRecordingListener("10088", ipn.Block)
		h := newTestUDPHandler(t, l, fg)
		src := netip.MustParseAddrPort("10.111.222.1:54000")
		dst := netip.MustParseAddrPort("198.51.100.50:443")

		// Trip gate via Connect (3 blocks).
		for i := 0; i < 3; i++ {
			_, _, _ = h.Connect(nil, src, dst, nil)
		}
		if entries, ingress := fg.stats(); entries != 1 || ingress != 1 {
			t.Fatalf("expected tripped gate (1,1), got (%d,%d)", entries, ingress)
		}

		// Allowed Error() path clears gate immediately without needing ingressTTL.
		l.setPID(ipn.Exit)
		h.Error(nil, src, dst, errors.New("recovered"))
		if entries, ingress := fg.stats(); entries != 0 || ingress != 0 {
			t.Fatalf("expected cleared gate (0,0) after allow, got (%d,%d)", entries, ingress)
		}

		// Subsequent Connect goes through onFlow() without being blackholed.
		l.waitSummaries(t, 3)
		l.clearSummaries()
		l.setPID(ipn.Block)
		before := l.flowCalls.Load()
		_, _, _ = h.Connect(nil, src, dst, nil)
		if after := l.flowCalls.Load(); after != before+1 {
			t.Fatalf("expected Connect to reach onFlow() after clearAllowed, before=%d after=%d", before, after)
		}
		smms := l.waitSummaries(t, 1)
		if len(smms) != 1 || smms[0].Msg != errUdpFirewalled.Error() {
			t.Fatalf("expected fresh fast-fail UDP summary after recovery, got %+v", smms)
		}
	})
}

func TestCrossUIDPreOnFlowIsolation(t *testing.T) {
	useFilterBlockMode(t)

	now := time.Unix(1700004000, 0)
	fg := newFloodGate(floodGateConfig{
		tripThreshold:   2,
		window:          8 * time.Second,
		gateTTL:         30 * time.Second,
		ingressTTL:      5 * time.Second,
		summaryInterval: 15 * time.Second,
		now:             func() time.Time { return now },
	})
	l := newRecordingListener("10001", ipn.Block)
	src := netip.MustParseAddrPort("10.111.222.1:43000")
	dst := netip.MustParseAddrPort("198.51.100.60:443")

	t.Run("tcp", func(t *testing.T) {
		h := newTestTCPHandler(t, l, fg)
		for i := 0; i < 3; i++ {
			if open := h.Proxy(&netstack.GTCPConn{}, src, dst); open {
				t.Fatalf("uid A hit %d: expected deny", i+1)
			}
		}
		if !h.ShouldDrop(src, dst) {
			t.Fatal("expected ShouldDrop=true for tripped uid A")
		}

		// Wait for the two fast-fail summaries from UID A before replacing h.listener
		// so sendSummary() cannot race with listener replacement or leak into lB.
		l.waitSummaries(t, 2)
		// UID B shares the exact same src IP + dst and has never called clearAllowed.
		// It must NOT be dropped by UID A's cached deny.
		lB := newRecordingListener("10002", ipn.Exit)
		h.listener = lB
		if h.ShouldDrop(src, dst) {
			t.Fatal("expected ShouldDrop=false for distinct uid B sharing src IP + dst")
		}
		h.Proxy(&netstack.GTCPConn{}, netip.MustParseAddrPort("10.111.222.1:43001"), dst)
		if lB.flowCalls.Load() != 1 {
			t.Fatalf("expected uid B to reach Flow(), got %d calls", lB.flowCalls.Load())
		}
	})

	t.Run("udp", func(t *testing.T) {
		lA := newRecordingListener("10001", ipn.Block)
		h := newTestUDPHandler(t, lA, newFloodGate(floodGateConfig{
			tripThreshold:   2,
			window:          8 * time.Second,
			gateTTL:         30 * time.Second,
			ingressTTL:      5 * time.Second,
			summaryInterval: 15 * time.Second,
			now:             func() time.Time { return now },
		}))
		for i := 0; i < 3; i++ {
			_, _, _ = h.Connect(nil, src, dst, nil)
		}
		// Wait for the two fast-fail summaries from UID A before replacing h.listener
		// so sendSummary() cannot race with listener replacement or leak into lB.
		lA.waitSummaries(t, 2)
		lB := newRecordingListener("10002", ipn.Exit)
		h.listener = lB
		if h.shouldDropIngress(src, dst) {
			t.Fatal("expected shouldDropIngress=false for distinct uid B sharing src IP + dst")
		}
		// Stop Connect after onFlow/judge so an allowed (ipn.Exit) flow
		// returns before calling gconn.Establish() on the nil test conn.
		h.status.Store(HDLEND)
		_, _, _ = h.Connect(nil, netip.MustParseAddrPort("10.111.222.1:43002"), dst, nil)
		if lB.flowCalls.Load() != 1 {
			t.Fatalf("expected uid B UDP Connect to reach Flow(), got %d calls", lB.flowCalls.Load())
		}
	})
}

func TestTCPHappyEyeballsFalsePreDrop(t *testing.T) {
	useFilterBlockMode(t)
	prevHE := settings.HappyEyeballs.Swap(false)
	t.Cleanup(func() {
		settings.HappyEyeballs.Store(prevHE)
	})

	now := time.Unix(1700005000, 0)
	fg := newFloodGate(floodGateConfig{
		tripThreshold:   2,
		window:          8 * time.Second,
		gateTTL:         30 * time.Second,
		ingressTTL:      5 * time.Second,
		summaryInterval: 15 * time.Second,
		now:             func() time.Time { return now },
	})
	l := newRecordingListener("10099", ipn.Block)
	h := newTestTCPHandler(t, l, fg)

	var pd netstack.GPreDropper = h
	src := netip.MustParseAddrPort("10.111.222.1:44000")
	dst := netip.MustParseAddrPort("198.51.100.70:443")

	for i := 0; i < 3; i++ {
		h.Proxy(&netstack.GTCPConn{}, src, dst)
	}
	if !pd.ShouldDrop(src, dst) {
		t.Fatal("expected GPreDropper.ShouldDrop=true with HappyEyeballs=false")
	}
}

func TestEndFlushAfterContextCancel(t *testing.T) {
	useFilterBlockMode(t)

	now := time.Unix(1700006000, 0)
	fg := newFloodGate(floodGateConfig{
		tripThreshold:   2,
		window:          8 * time.Second,
		gateTTL:         30 * time.Second,
		ingressTTL:      5 * time.Second,
		summaryInterval: 15 * time.Second,
		now:             func() time.Time { return now },
	})
	l := newRecordingListener("10111", ipn.Block)
	ctx, cancel := context.WithCancel(context.Background())
	h := &tcpHandler{
		baseHandler: newBaseHandler(ctx, dnsx.NetTypeTCP, &stubResolver{}, &stubProxyProvider{err: errors.New("no route")}, l),
		nat:         newTCPNat(),
	}
	h.fg = fg
	go h.processSummaries()

	src := netip.MustParseAddrPort("10.111.222.1:45000")
	dst := netip.MustParseAddrPort("198.51.100.80:443")

	// Trip gate (3 blocks: 2 fast-fail summaries + 1 pending suppressed drop).
	for i := 0; i < 3; i++ {
		h.Proxy(&netstack.GTCPConn{}, src, dst)
	}
	l.waitSummaries(t, 2)
	l.clearSummaries()

	// Cancel ctx first (simulating context.AfterFunc shutdown where ctx is already
	// canceled and processSummaries() may have exited), then invoke End().
	cancel()
	time.Sleep(25 * time.Millisecond)
	h.End()

	smms := l.waitSummaries(t, 1)
	if len(smms) != 1 || !strings.Contains(smms[0].Msg, "suppressed 1 repeats") {
		t.Fatalf("expected terminal coalesced summary after ctx cancel, got %+v", smms)
	}
}

func TestUnknownUIDNeverCrossDrops(t *testing.T) {
	useFilterBlockMode(t)

	now := time.Unix(1700007000, 0)
	fg := newFloodGate(floodGateConfig{
		tripThreshold:   2,
		window:          8 * time.Second,
		gateTTL:         30 * time.Second,
		ingressTTL:      5 * time.Second,
		summaryInterval: 15 * time.Second,
		now:             func() time.Time { return now },
	})
	l := newRecordingListener(UNKNOWN_UID_STR, ipn.Block)
	h := newTestTCPHandler(t, l, fg)
	src := netip.MustParseAddrPort("10.111.222.1:46000")
	dst := netip.MustParseAddrPort("198.51.100.90:443")

	for i := 0; i < 3; i++ {
		if open := h.Proxy(&netstack.GTCPConn{}, src, dst); open {
			t.Fatalf("unknown UID hit %d: expected deny", i+1)
		}
	}
	// Primary entry trips, but port-agnostic ingress cache must remain empty for "-1".
	if entries, ingress := fg.stats(); entries != 1 || ingress != 0 {
		t.Fatalf("expected stats (1,0) for unknown UID, got (%d,%d)", entries, ingress)
	}
	// Another flow attributed to "-1" must never be dropped at pre-onFlow ingress.
	if h.ShouldDrop(netip.MustParseAddrPort("10.111.222.1:46001"), dst) {
		t.Fatal("expected ShouldDrop=false for unattributed UID -1")
	}
	// Verify empty and unknown sentinel UIDs are also never cached at ingress.
	for _, sentinel := range []string{"", unknownFloodUID} {
		for i := 0; i < 3; i++ {
			fg.recordBlock(sentinel, "tcp", src, dst, "cid-s", errTestBlocked)
		}
	}
	if _, ingress := fg.stats(); ingress != 0 {
		t.Fatalf("expected ingress=0 for sentinel UIDs, got %d", ingress)
	}
}

func TestPreflowFallthroughNoRepeat(t *testing.T) {
	useFilterBlockMode(t)

	now := time.Unix(1700008000, 0)
	fg := newFloodGate(floodGateConfig{
		tripThreshold:   2,
		window:          8 * time.Second,
		gateTTL:         30 * time.Second,
		ingressTTL:      5 * time.Second,
		summaryInterval: 15 * time.Second,
		now:             func() time.Time { return now },
	})
	lA := newRecordingListener("10001", ipn.Block)
	h := newTestTCPHandler(t, lA, fg)
	src := netip.MustParseAddrPort("10.111.222.1:47000")
	dst := netip.MustParseAddrPort("198.51.100.95:443")

	for i := 0; i < 3; i++ {
		if open := h.Proxy(&netstack.GTCPConn{}, src, dst); open {
			t.Fatalf("uid A hit %d: expected deny", i+1)
		}
	}
	lA.waitSummaries(t, 2)

	// UID B triggers a UID mismatch in shouldDropIngressWithPreflow; fallthrough
	// into onFlowWithPreflow must reuse that Preflow result without calling it twice.
	lB := newRecordingListener("10002", ipn.Exit)
	h.listener = lB
	drop, cached := h.shouldDropIngressWithPreflow(src, dst)
	if drop {
		t.Fatal("expected drop=false for distinct UID B")
	}
	if !cached.done || cached.pre == nil || cached.pre.UID != "10002" {
		t.Fatalf("expected cached preflow for UID 10002, got %+v", cached)
	}
	h.onFlowWithPreflow(src, dst, cached)
	if got := lB.preflowCalls.Load(); got != 1 {
		t.Fatalf("expected 1 Preflow call across check+fallthrough, got %d", got)
	}
	if got := lB.flowCalls.Load(); got != 1 {
		t.Fatalf("expected 1 Flow call after fallthrough, got %d", got)
	}

	// Simulate a timed-out Preflow (done=true, pre=nil): onFlowWithPreflow must
	// not invoke Preflow again and must still call Flow().
	lC := newRecordingListener("10003", ipn.Exit)
	h.listener = lC
	h.onFlowWithPreflow(src, dst, preflowCache{cid: "cid-timeout", done: true})
	if got := lC.preflowCalls.Load(); got != 0 {
		t.Fatalf("expected 0 Preflow calls after timed-out attribution, got %d", got)
	}
	if got := lC.flowCalls.Load(); got != 1 {
		t.Fatalf("expected 1 Flow call after timed-out attribution, got %d", got)
	}
}

func TestTCPShouldDropToProxyNoRepeatPreflow(t *testing.T) {
	useFilterBlockMode(t)

	now := time.Unix(1700009000, 0)
	fg := newFloodGate(floodGateConfig{
		tripThreshold:   2,
		window:          8 * time.Second,
		gateTTL:         30 * time.Second,
		ingressTTL:      5 * time.Second,
		summaryInterval: 15 * time.Second,
		now:             func() time.Time { return now },
	})
	lA := newRecordingListener("10001", ipn.Block)
	h := newTestTCPHandler(t, lA, fg)
	h.preDrop = newPreDropCache()
	src := netip.MustParseAddrPort("10.111.222.1:48000")
	dst := netip.MustParseAddrPort("198.51.100.99:443")

	for i := 0; i < 3; i++ {
		if open := h.Proxy(&netstack.GTCPConn{}, src, dst); open {
			t.Fatalf("uid A hit %d: expected deny", i+1)
		}
	}
	lA.waitSummaries(t, 2)

	// UID B triggers a UID mismatch in ShouldDrop; falling through into Proxy
	// must consume the cached Preflow result without invoking Preflow twice.
	lB := newRecordingListener("10002", ipn.Exit)
	h.listener = lB
	if h.ShouldDrop(src, dst) {
		t.Fatal("expected ShouldDrop=false for distinct UID B")
	}
	h.Proxy(&netstack.GTCPConn{}, src, dst)
	if got := lB.preflowCalls.Load(); got != 1 {
		t.Fatalf("expected 1 Preflow call across ShouldDrop+Proxy, got %d", got)
	}
	if got := lB.flowCalls.Load(); got != 1 {
		t.Fatalf("expected 1 Flow call after ShouldDrop+Proxy fallthrough, got %d", got)
	}
}

func TestTCPPreDropClearedOnDropOrError(t *testing.T) {
	useFilterBlockMode(t)

	now := time.Unix(1700009500, 0)
	fg := newFloodGate(floodGateConfig{
		tripThreshold:   2,
		window:          8 * time.Second,
		gateTTL:         30 * time.Second,
		ingressTTL:      5 * time.Second,
		summaryInterval: 15 * time.Second,
		now:             func() time.Time { return now },
	})
	l := newRecordingListener("10001", ipn.Block)
	h := newTestTCPHandler(t, l, fg)
	h.preDrop = newPreDropCache()

	src := netip.MustParseAddrPort("10.111.222.1:49001")
	dst := netip.MustParseAddrPort("198.51.100.201:443")

	// 1. Error() clears preDrop for failed/aborted flows.
	h.preDrop.put(src, dst, preflowCache{done: true, cid: "cid-10001"})
	if _, ok := h.preDrop.pop(src, dst); !ok {
		t.Fatal("expected preDrop entry to exist")
	}
	h.preDrop.put(src, dst, preflowCache{done: true, cid: "cid-10001"})
	h.Error(nil, src, dst, errors.New("aborted"))
	if _, ok := h.preDrop.pop(src, dst); ok {
		t.Fatal("expected preDrop to be cleared after Error()")
	}

	// 2. ShouldDrop() deletes stale preDrop entry when it drops.
	for i := 0; i < 3; i++ {
		if open := h.Proxy(&netstack.GTCPConn{}, src, dst); open {
			t.Fatalf("hit %d: expected deny", i+1)
		}
	}
	l.waitSummaries(t, 2)
	h.preDrop.put(src, dst, preflowCache{done: true, cid: "cid-10001"})
	if !h.ShouldDrop(src, dst) {
		t.Fatal("expected ShouldDrop=true for tripped flow")
	}
	if _, ok := h.preDrop.pop(src, dst); ok {
		t.Fatal("expected preDrop to be cleared after ShouldDrop drops")
	}
}
