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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/dnsx"
	"github.com/celzero/firestack/intra/ipn"
	"github.com/celzero/firestack/intra/netstack"
	"github.com/celzero/firestack/intra/settings"
)

type fakeDeadlineConn struct {
	net.Conn
	mu            sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time
	setBothCount  int
	setReadCount  int
	setWriteCount int
}

func (c *fakeDeadlineConn) SetDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setBothCount++
	c.readDeadline = t
	c.writeDeadline = t
	return nil
}

func (c *fakeDeadlineConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setReadCount++
	c.readDeadline = t
	return nil
}

func (c *fakeDeadlineConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setWriteCount++
	c.writeDeadline = t
	return nil
}

func (c *fakeDeadlineConn) deadlines() (r, w time.Time, both, rc, wc int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.readDeadline, c.writeDeadline, c.setBothCount, c.setReadCount, c.setWriteCount
}

func TestExtendDeadlines(t *testing.T) {
	t.Run("extendr_clear_preserves_write_deadline", func(t *testing.T) {
		wd := time.Now().Add(10 * time.Second)
		rd := time.Now().Add(5 * time.Second)
		c := &fakeDeadlineConn{readDeadline: rd, writeDeadline: wd}

		extendr(c, 0)
		gotR, gotW, both, rc, wc := c.deadlines()
		if !gotR.IsZero() {
			t.Fatalf("expected read deadline cleared, got %v", gotR)
		}
		if !gotW.Equal(wd) {
			t.Fatalf("expected write deadline %v preserved, got %v", wd, gotW)
		}
		if both != 0 || rc != 1 || wc != 0 {
			t.Fatalf("unexpected counts both=%d read=%d write=%d", both, rc, wc)
		}
	})

	t.Run("extendw_clear_preserves_read_deadline", func(t *testing.T) {
		rd := time.Now().Add(10 * time.Second)
		wd := time.Now().Add(5 * time.Second)
		c := &fakeDeadlineConn{readDeadline: rd, writeDeadline: wd}

		extendw(c, -time.Second)
		gotR, gotW, both, rc, wc := c.deadlines()
		if !gotW.IsZero() {
			t.Fatalf("expected write deadline cleared, got %v", gotW)
		}
		if !gotR.Equal(rd) {
			t.Fatalf("expected read deadline %v preserved, got %v", rd, gotR)
		}
		if both != 0 || rc != 0 || wc != 1 {
			t.Fatalf("unexpected counts both=%d read=%d write=%d", both, rc, wc)
		}
	})

	t.Run("extendc_asymmetric_r_set_w_clear", func(t *testing.T) {
		c := &fakeDeadlineConn{writeDeadline: time.Now().Add(time.Minute)}
		extendc(c, 5*time.Second, 0)
		gotR, gotW, both, rc, wc := c.deadlines()
		if gotR.IsZero() {
			t.Fatalf("expected non-zero read deadline")
		}
		if !gotW.IsZero() {
			t.Fatalf("expected write deadline cleared, got %v", gotW)
		}
		if both != 0 || rc != 1 || wc != 1 {
			t.Fatalf("unexpected counts both=%d read=%d write=%d", both, rc, wc)
		}
	})

	t.Run("extendc_asymmetric_r_clear_w_set", func(t *testing.T) {
		c := &fakeDeadlineConn{readDeadline: time.Now().Add(time.Minute)}
		extendc(c, 0, 5*time.Second)
		gotR, gotW, both, rc, wc := c.deadlines()
		if !gotR.IsZero() {
			t.Fatalf("expected read deadline cleared, got %v", gotR)
		}
		if gotW.IsZero() {
			t.Fatalf("expected non-zero write deadline")
		}
		if both != 0 || rc != 1 || wc != 1 {
			t.Fatalf("unexpected counts both=%d read=%d write=%d", both, rc, wc)
		}
	})

	t.Run("extendc_equal_uses_SetDeadline", func(t *testing.T) {
		c := &fakeDeadlineConn{}
		extendc(c, 5*time.Second, 5*time.Second)
		gotR, gotW, both, rc, wc := c.deadlines()
		if gotR.IsZero() || gotW.IsZero() {
			t.Fatalf("expected both deadlines set, got r=%v w=%v", gotR, gotW)
		}
		if both != 1 || rc != 0 || wc != 0 {
			t.Fatalf("unexpected counts both=%d read=%d write=%d", both, rc, wc)
		}

		extendc(c, 0, 0)
		gotR, gotW, both, rc, wc = c.deadlines()
		if !gotR.IsZero() || !gotW.IsZero() {
			t.Fatalf("expected both deadlines cleared, got r=%v w=%v", gotR, gotW)
		}
		if both != 2 || rc != 0 || wc != 0 {
			t.Fatalf("unexpected counts both=%d read=%d write=%d", both, rc, wc)
		}
	})

	t.Run("sub_millisecond_positive_sets_deadline", func(t *testing.T) {
		c := &fakeDeadlineConn{}
		extendr(c, 500*time.Microsecond)
		extendw(c, 500*time.Microsecond)
		gotR, gotW, _, _, _ := c.deadlines()
		if gotR.IsZero() || gotW.IsZero() {
			t.Fatalf("expected sub-millisecond durations to set deadlines, got r=%v w=%v", gotR, gotW)
		}
	})

	t.Run("nil_and_typed_nil_safe", func(t *testing.T) {
		var typedNil *fakeDeadlineConn
		extendc(nil, time.Second, 0)
		extendc(typedNil, time.Second, 0)
		extend(nil, time.Second)
		extend(typedNil, time.Second)
		extendr(nil, 0)
		extendr(typedNil, 0)
		extendw(nil, 0)
		extendw(typedNil, 0)
	})
}

type fakeFlowListener struct {
	pre  *PreMark
	flow *Mark
	in   *Mark
}

func (l *fakeFlowListener) Preflow(_ int32, _ int32, _, _, _ string) *PreMark { return l.pre }
func (l *fakeFlowListener) Flow(_ int32, _ int32, _, _, _, _, _, _, _ string, _ bool) *Mark {
	return l.flow
}
func (l *fakeFlowListener) Inflow(_ int32, _ int32, _, _, _ string) *Mark { return l.in }
func (l *fakeFlowListener) Flowing(*Mark)                                 {}
func (l *fakeFlowListener) Postflow(*FlowSummary)                         {}

type fakeResolver struct {
	dnsx.Resolver
	isDNS bool
}

func (r *fakeResolver) Gateway() dnsx.Gateway         { return nil }
func (r *fakeResolver) IsDnsAddrPort(netip.AddrPort) bool { return r.isDNS }

type fakeProxyProvider struct {
	ipn.ProxyProvider
	autoActive bool
}

func (p *fakeProxyProvider) AutoActive() bool { return p.autoActive }

func newTestBaseHandler(t *testing.T, l FlowListener, isDNS bool) *baseHandler {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	return newBaseHandler(ctx, ProtoTypeTCP, &fakeResolver{isDNS: isDNS}, &fakeProxyProvider{}, l)
}

func saveFlowSettings(t *testing.T) {
	t.Helper()
	prevBlock := settings.BlockMode.Load()
	prevLoop := settings.Loopingback.Load()
	t.Cleanup(func() {
		settings.BlockMode.Store(prevBlock)
		settings.Loopingback.Store(prevLoop)
	})
}

func TestOptionsBlockMutationGuard(t *testing.T) {
	saveFlowSettings(t)
	settings.BlockMode.Store(settings.BlockModeFilter)
	settings.Loopingback.Store(false)

	src := netip.MustParseAddrPort("10.0.0.2:12345")
	dst := netip.MustParseAddrPort("93.184.216.34:443")

	assertSentinelsIntact := func(t *testing.T) {
		t.Helper()
		if optionsBlock.PIDCSV != ipn.Block {
			t.Fatalf("optionsBlock.PIDCSV mutated: got %q, want %q", optionsBlock.PIDCSV, ipn.Block)
		}
		if optionsExit.PIDCSV != ipn.Exit {
			t.Fatalf("optionsExit.PIDCSV mutated: got %q, want %q", optionsExit.PIDCSV, ipn.Exit)
		}
	}

	t.Run("onFlow_nil_mark_self_uid_does_not_mutate_optionsBlock", func(t *testing.T) {
		h := newTestBaseHandler(t, &fakeFlowListener{
			pre:  &PreMark{UID: "1000", IsUidSelf: true},
			flow: nil,
		}, false)

		res, _, _, _ := h.onFlow(src, dst)
		if res == nil {
			t.Fatalf("expected non-nil Mark")
		}
		if res == optionsBlock {
			t.Fatalf("expected copy of optionsBlock, got shared pointer")
		}
		if res.PIDCSV != ipn.Block {
			t.Fatalf("expected PIDCSV %q, got %q", ipn.Block, res.PIDCSV)
		}
		res.PIDCSV = "mutated"
		assertSentinelsIntact(t)
	})

	t.Run("onFlow_self_uid_override_clones_listener_mark", func(t *testing.T) {
		shared := &Mark{CID: "c1", PIDCSV: "Proxy1"}
		h := newTestBaseHandler(t, &fakeFlowListener{
			pre:  &PreMark{UID: "1000", IsUidSelf: true},
			flow: shared,
		}, false)

		res, _, _, _ := h.onFlow(src, dst)
		if res == shared {
			t.Fatalf("expected cloned Mark before PIDCSV override")
		}
		if res.PIDCSV != ipn.Exit {
			t.Fatalf("expected overridden PIDCSV %q, got %q", ipn.Exit, res.PIDCSV)
		}
		if shared.PIDCSV != "Proxy1" {
			t.Fatalf("shared listener Mark mutated: got %q", shared.PIDCSV)
		}
		assertSentinelsIntact(t)
	})

	t.Run("onFlow_empty_pidcsv_clones_listener_mark", func(t *testing.T) {
		shared := &Mark{CID: "c2", PIDCSV: ""}
		h := newTestBaseHandler(t, &fakeFlowListener{
			pre:  &PreMark{UID: "10123"},
			flow: shared,
		}, false)

		res, _, _, _ := h.onFlow(src, dst)
		if res == shared {
			t.Fatalf("expected cloned Mark before empty PIDCSV default")
		}
		if res.PIDCSV != ipn.Exit {
			t.Fatalf("expected default PIDCSV %q, got %q", ipn.Exit, res.PIDCSV)
		}
		if shared.PIDCSV != "" {
			t.Fatalf("shared listener Mark mutated: got %q", shared.PIDCSV)
		}
		assertSentinelsIntact(t)
	})

	t.Run("onInflow_sink_and_nil_return_copies", func(t *testing.T) {
		h := newTestBaseHandler(t, &fakeFlowListener{in: nil}, false)

		settings.BlockMode.Store(settings.BlockModeSink)
		resSink := h.onInflow(src, dst)
		if resSink == optionsBlock || resSink.PIDCSV != ipn.Block {
			t.Fatalf("expected copy of optionsBlock on sink, got %+v", resSink)
		}

		settings.BlockMode.Store(settings.BlockModeFilter)
		resNil := h.onInflow(src, dst)
		if resNil == optionsBlock || resNil.PIDCSV != ipn.Block {
			t.Fatalf("expected copy of optionsBlock on nil inflow, got %+v", resNil)
		}
		resNil.PIDCSV = "mutated"
		assertSentinelsIntact(t)
	})

	t.Run("maybeReplaceDest_nil_safe", func(t *testing.T) {
		h := newTestBaseHandler(t, &fakeFlowListener{}, false)
		target := dst
		h.maybeReplaceDest(nil, &target)
		if target != dst {
			t.Fatalf("expected target unchanged, got %v", target)
		}
	})
}

type fakeMinConn struct {
	core.MinConn
	closed atomic.Int32
}

func (c *fakeMinConn) Close() error {
	c.closed.Add(1)
	return nil
}

func TestTCPHandlerErrorClosesGconn(t *testing.T) {
	saveFlowSettings(t)
	settings.BlockMode.Store(settings.BlockModeFilter)
	settings.Loopingback.Store(false)

	src := netip.MustParseAddrPort("10.0.0.2:44444")
	dst := netip.MustParseAddrPort("93.184.216.34:443")

	newTCP := func(l FlowListener) *tcpHandler {
		return &tcpHandler{
			baseHandler: newTestBaseHandler(t, l, false),
			nat:         newTCPNat(),
		}
	}

	t.Run("invalid_addrs_close_gconn", func(t *testing.T) {
		h := newTCP(&fakeFlowListener{})
		conn := &fakeMinConn{}
		h.handleError(conn, netip.AddrPort{}, dst, errors.New("bad src"))
		if conn.closed.Load() != 1 {
			t.Fatalf("expected gconn closed once on invalid src, got %d", conn.closed.Load())
		}

		conn2 := &fakeMinConn{}
		h.handleError(conn2, src, netip.AddrPort{}, errors.New("bad dst"))
		if conn2.closed.Load() != 1 {
			t.Fatalf("expected gconn closed once on invalid dst, got %d", conn2.closed.Load())
		}
	})

	t.Run("non_blocked_error_closes_gconn_and_queues_summary", func(t *testing.T) {
		h := newTCP(&fakeFlowListener{
			pre:  &PreMark{UID: "10123"},
			flow: &Mark{CID: "c-exit", PIDCSV: ipn.Exit},
		})
		conn := &fakeMinConn{}
		h.handleError(conn, src, dst, errors.New("connect failed"))
		if conn.closed.Load() != 1 {
			t.Fatalf("expected gconn closed once on non-blocked error, got %d", conn.closed.Load())
		}
		select {
		case smm := <-h.smmch:
			if smm.ID != "c-exit" {
				t.Fatalf("unexpected summary ID: %q", smm.ID)
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for queued summary")
		}
	})

	t.Run("blocked_error_stalls_and_closes_gconn", func(t *testing.T) {
		h := newTCP(&fakeFlowListener{
			pre:  &PreMark{UID: "10123"},
			flow: &Mark{CID: "c-block", PIDCSV: ipn.Block},
		})
		conn := &fakeMinConn{}
		h.handleError(conn, src, dst, errors.New("blocked"))

		deadline := time.Now().Add(time.Second)
		for conn.closed.Load() == 0 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if conn.closed.Load() != 1 {
			t.Fatalf("expected blocked gconn closed once, got %d", conn.closed.Load())
		}
		select {
		case smm := <-h.smmch:
			if smm.PID != ipn.Block {
				t.Fatalf("expected PID %q, got %q", ipn.Block, smm.PID)
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for blocked summary")
		}
	})

	t.Run("typed_nil_gtcpconn_safe", func(t *testing.T) {
		h := newTCP(&fakeFlowListener{
			pre:  &PreMark{UID: "10123"},
			flow: &Mark{CID: "c-nil", PIDCSV: ipn.Exit},
		})
		var gconn *netstack.GTCPConn
		h.Error(gconn, src, dst, errors.New("nil gconn"))
	})
}

func TestTCPNatBoundedEviction(t *testing.T) {
	now := time.Unix(1000, 0)
	clk := func() time.Time { return now }

	s1 := netip.MustParseAddrPort("10.0.0.2:1001")
	s2 := netip.MustParseAddrPort("10.0.0.2:1002")
	s3 := netip.MustParseAddrPort("10.0.0.2:1003")
	s4 := netip.MustParseAddrPort("10.0.0.2:1004")
	e1 := netip.MustParseAddrPort("192.0.2.1:2001")
	e2 := netip.MustParseAddrPort("192.0.2.1:2002")
	e3 := netip.MustParseAddrPort("192.0.2.1:2003")
	e4 := netip.MustParseAddrPort("192.0.2.1:2004")

	t.Run("lru_cap_and_multi_pid_eviction", func(t *testing.T) {
		nat := newTCPNatWithConfig(3, 10*time.Second, clk)
		nat.assoc("p1", s1, e1)
		nat.assoc("p1", s2, e2)
		nat.assoc("p2", s3, e3)
		if nat.len() != 3 {
			t.Fatalf("expected len 3, got %d", nat.len())
		}

		// Touch s1 so s2 becomes the LRU entry.
		if got, ok := nat.lookup("p1", s1); !ok || got != e1 {
			t.Fatalf("expected s1 -> %v, got %v (%t)", e1, got, ok)
		}

		nat.assoc("p2", s4, e4)
		if nat.len() != 3 {
			t.Fatalf("expected bounded len 3, got %d", nat.len())
		}
		if _, ok := nat.lookup("p1", s2); ok {
			t.Fatalf("expected LRU entry s2 to be evicted")
		}
		if _, ok := nat.lookup("p1", s1); !ok {
			t.Fatalf("expected MRU entry s1 to remain")
		}
		if _, ok := nat.lookup("p2", s3); !ok {
			t.Fatalf("expected s3 to remain")
		}
		if _, ok := nat.lookup("p2", s4); !ok {
			t.Fatalf("expected s4 to remain")
		}
	})

	t.Run("update_in_place_and_reset", func(t *testing.T) {
		nat := newTCPNatWithConfig(2, time.Minute, clk)
		nat.assoc("p1", s1, e1)
		nat.assoc("p1", s1, e2)
		if nat.len() != 1 {
			t.Fatalf("expected len 1 after update, got %d", nat.len())
		}
		if got, ok := nat.lookup("p1", s1); !ok || got != e2 {
			t.Fatalf("expected updated %v, got %v (%t)", e2, got, ok)
		}
		nat.reset()
		if nat.len() != 0 {
			t.Fatalf("expected len 0 after reset, got %d", nat.len())
		}
		nat.assoc("p1", s1, e1)
		if nat.len() != 1 {
			t.Fatalf("expected len 1 after re-assoc, got %d", nat.len())
		}
	})

	t.Run("ttl_expiry_on_lookup_and_assoc_sweep", func(t *testing.T) {
		now = time.Unix(2000, 0)
		nat := newTCPNatWithConfig(2, 100*time.Millisecond, clk)
		nat.assoc("p1", s1, e1)
		now = now.Add(50 * time.Millisecond)
		nat.assoc("p1", s2, e2)

		// Expire s1 (at +150ms > 100ms), while s2 is still valid (at +100ms, not > 100ms).
		now = now.Add(100 * time.Millisecond)
		// Inserting s3 should sweep expired s1 without evicting fresh s2.
		nat.assoc("p1", s3, e3)
		if nat.len() != 2 {
			t.Fatalf("expected len 2, got %d", nat.len())
		}
		if _, ok := nat.lookup("p1", s2); !ok {
			t.Fatalf("expected fresh s2 to survive sweep")
		}
		if _, ok := nat.lookup("p1", s3); !ok {
			t.Fatalf("expected s3 present")
		}

		// Advance past s2/s3 TTL and verify lookup evicts expired entry.
		now = now.Add(200 * time.Millisecond)
		if _, ok := nat.lookup("p1", s2); ok {
			t.Fatalf("expected expired s2 lookup to fail")
		}
		if nat.len() != 1 {
			t.Fatalf("expected expired s2 deleted on lookup, len=%d", nat.len())
		}
	})

	t.Run("invalid_inputs_ignored", func(t *testing.T) {
		var nilNat *tcpNat
		nilNat.assoc("p1", s1, e1)
		nilNat.reset()
		if _, ok := nilNat.lookup("p1", s1); ok {
			t.Fatalf("expected false from nil lookup")
		}
		if nilNat.len() != 0 {
			t.Fatalf("expected 0 from nil len")
		}

		nat := newTCPNatWithConfig(2, time.Minute, clk)
		nat.assoc("", s1, e1)
		nat.assoc("p1", netip.AddrPort{}, e1)
		nat.assoc("p1", s1, netip.AddrPort{})
		if nat.len() != 0 {
			t.Fatalf("expected 0 entries for invalid inputs, got %d", nat.len())
		}
	})

	t.Run("cross_family_mapping_allowed_and_checked_on_lookup", func(t *testing.T) {
		nat := newTCPNatWithConfig(2, time.Minute, clk)
		e6 := netip.MustParseAddrPort("[2001:db8::1]:2001")
		nat.assoc("p1", s1, e6)
		if got, ok := nat.lookup("p1", s1); !ok || got != e6 {
			t.Fatalf("expected cross-family mapping %v -> %v, got %v (%t)", s1, e6, got, ok)
		}
		h := &tcpHandler{nat: nat}
		dst4 := netip.MustParseAddrPort("93.184.216.34:443")
		dst6 := netip.MustParseAddrPort("[2001:db8::2]:443")
		if got := h.natLookup("p1", s1, dst4); got.IsValid() {
			t.Fatalf("expected invalid natLookup for mismatched v4 target, got %v", got)
		}
		if got := h.natLookup("p1", s1, dst6); got != e6 {
			t.Fatalf("expected natLookup to return %v for v6 target, got %v", e6, got)
		}
	})

	t.Run("concurrent_access_bounded", func(t *testing.T) {
		nat := newTCPNatWithConfig(16, time.Minute, time.Now)
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for i := 0; i < 64; i++ {
					src := netip.AddrPortFrom(netip.MustParseAddr("10.0.0.2"), uint16(1000+id*64+i))
					ext := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), uint16(2000+i))
					nat.assoc("p1", src, ext)
					nat.lookup("p1", src)
					if i%31 == 0 {
						nat.reset()
					}
				}
			}(g)
		}
		wg.Wait()
		if nat.len() > 16 {
			t.Fatalf("expected bounded len <= 16, got %d", nat.len())
		}
	})
}

type fakeEstablishConn struct {
	net.Conn
	closed atomic.Int32
	open   bool
	estErr error
}

func (c *fakeEstablishConn) Close() error {
	c.closed.Add(1)
	return nil
}

func (c *fakeEstablishConn) Establish() (bool, error) {
	return c.open, c.estErr
}

type fakeCloseNetConn struct {
	net.Conn
	closed atomic.Int32
}

func (c *fakeCloseNetConn) Close() error {
	c.closed.Add(1)
	return nil
}

func TestTCPHandlerReverseProxyClosesOnEstablishFailure(t *testing.T) {
	saveFlowSettings(t)
	settings.BlockMode.Store(settings.BlockModeFilter)
	settings.Loopingback.Store(false)

	to := netip.MustParseAddrPort("10.0.0.2:443")
	from := netip.MustParseAddrPort("93.184.216.34:54321")

	newTCP := func(l FlowListener) *tcpHandler {
		return &tcpHandler{
			baseHandler: newTestBaseHandler(t, l, false),
			nat:         newTCPNat(),
		}
	}

	t.Run("establish_failure_closes_both_and_queues_summary", func(t *testing.T) {
		h := newTCP(&fakeFlowListener{
			in: &Mark{CID: "c-rev-fail", UID: "10123", PIDCSV: ipn.Ingress},
		})
		gconn := &fakeEstablishConn{open: false, estErr: errors.New("handshake failed")}
		in := &fakeCloseNetConn{}

		if ok := h.reverseProxy(gconn, in, to, from); ok {
			t.Fatalf("expected reverseProxy to return false on !Establish")
		}
		if gconn.closed.Load() != 1 {
			t.Fatalf("expected gconn closed once, got %d", gconn.closed.Load())
		}
		if in.closed.Load() != 1 {
			t.Fatalf("expected in closed once, got %d", in.closed.Load())
		}
		select {
		case smm := <-h.smmch:
			if smm.ID != "c-rev-fail" {
				t.Fatalf("unexpected summary ID: %q", smm.ID)
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for queued summary")
		}
	})

	t.Run("blocked_pid_closes_both", func(t *testing.T) {
		h := newTCP(&fakeFlowListener{
			in: &Mark{CID: "c-rev-block", UID: "10123", PIDCSV: ipn.Block},
		})
		gconn := &fakeEstablishConn{open: true}
		in := &fakeCloseNetConn{}

		h.reverseProxy(gconn, in, to, from)
		if gconn.closed.Load() != 1 {
			t.Fatalf("expected blocked gconn closed once, got %d", gconn.closed.Load())
		}
		if in.closed.Load() != 1 {
			t.Fatalf("expected blocked in closed once, got %d", in.closed.Load())
		}
		select {
		case smm := <-h.smmch:
			if smm.ID != "c-rev-block" {
				t.Fatalf("unexpected summary ID: %q", smm.ID)
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for blocked summary")
		}
	})

	t.Run("typed_nil_gtcpconn_safe", func(t *testing.T) {
		h := newTCP(&fakeFlowListener{
			in: &Mark{CID: "c-rev-nil", UID: "10123", PIDCSV: ipn.Ingress},
		})
		var gconn *netstack.GTCPConn
		in := &fakeCloseNetConn{}
		if ok := h.ReverseProxy(gconn, in, to, from); ok {
			t.Fatalf("expected ReverseProxy to return false on nil gconn")
		}
		if in.closed.Load() != 1 {
			t.Fatalf("expected in closed once on nil gconn, got %d", in.closed.Load())
		}
	})
}

func TestTCPHandlerNatAssocBeforeForward(t *testing.T) {
	h := &tcpHandler{
		baseHandler: newTestBaseHandler(t, &fakeFlowListener{}, false),
		nat:         newTCPNat(),
	}

	pid := ipn.Exit
	src := netip.MustParseAddrPort("10.0.0.2:41000")
	target := netip.MustParseAddrPort("93.184.216.34:443")
	dstlocal1 := net.TCPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.10:51001"))
	dstlocal2 := net.TCPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.10:51002"))

	c1Local, c1LocalPeer := net.Pipe()
	c1Remote, c1RemotePeer := net.Pipe()
	t.Cleanup(func() {
		_ = c1Local.Close()
		_ = c1LocalPeer.Close()
		_ = c1Remote.Close()
		_ = c1RemotePeer.Close()
	})

	smm1 := tcpSummary("c-nat-1", "10123", src.Addr(), target.Addr())
	smm1.PID = pid

	// Associate before launching forward, matching tcpHandler.handle.
	h.natAssoc(smm1.PID, src, dstlocal1)
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		h.forward(c1Local, c1Remote, smm1)
	}()

	// While forward is still blocked/active, natLookup must resolve dstlocal1.
	got := h.natLookup(pid, src, target)
	want1 := netip.MustParseAddrPort("192.0.2.10:51001")
	if got != want1 {
		t.Fatalf("natLookup while forward active = %v, want %v", got, want1)
	}

	// A newer connection associates dstlocal2.
	h.natAssoc(pid, src, dstlocal2)
	want2 := netip.MustParseAddrPort("192.0.2.10:51002")
	if got2 := h.natLookup(pid, src, target); got2 != want2 {
		t.Fatalf("natLookup after newer assoc = %v, want %v", got2, want2)
	}

	// Closing the older connection later must not overwrite the newer natAssoc entry.
	_ = c1LocalPeer.Close()
	_ = c1RemotePeer.Close()
	select {
	case <-done1:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for older forward to exit")
	}

	if gotAfter := h.natLookup(pid, src, target); gotAfter != want2 {
		t.Fatalf("older connection close overwrote natAssoc: got %v, want %v", gotAfter, want2)
	}
}

type fakeTranslatingGateway struct {
	dnsx.Gateway
	translating bool
}

func (g *fakeTranslatingGateway) Translating() bool { return g.translating }
func (g *fakeTranslatingGateway) X(netip.Addr, string, string, ...string) ([]netip.Addr, bool) {
	return nil, false
}
func (g *fakeTranslatingGateway) PTR(netip.Addr, string, string, string, bool) (string, bool) {
	return "", false
}
func (g *fakeTranslatingGateway) RDNSBL(netip.Addr) string { return "" }

type fakeGwResolver struct {
	dnsx.Resolver
	gw dnsx.Gateway
}

func (r *fakeGwResolver) Gateway() dnsx.Gateway          { return r.gw }
func (r *fakeGwResolver) IsDnsAddrPort(netip.AddrPort) bool { return false }

type countingFlowListener struct {
	pre       *PreMark
	flow      *Mark
	flowCalls atomic.Int32
}

func (l *countingFlowListener) Preflow(_ int32, _ int32, _, _, _ string) *PreMark { return l.pre }
func (l *countingFlowListener) Flow(_ int32, _ int32, _, _, _, _, _, _, _ string, _ bool) *Mark {
	l.flowCalls.Add(1)
	return l.flow
}
func (l *countingFlowListener) Inflow(_ int32, _ int32, _, _, _ string) *Mark { return nil }
func (l *countingFlowListener) Flowing(*Mark)                                 {}
func (l *countingFlowListener) Postflow(*FlowSummary)                         {}

func TestOrphanAlgIPCGNATAndBlockModeNone(t *testing.T) {
	saveFlowSettings(t)
	settings.Loopingback.Store(false)

	src := netip.MustParseAddrPort("10.0.0.2:40000")
	cgnatDst := netip.MustParseAddrPort("100.64.1.2:443")
	alg6Dst := netip.MustParseAddrPort("[64:ff9b:1:da19:100::1]:443")
	gw := &fakeTranslatingGateway{translating: true}

	newHandler := func(l FlowListener) *baseHandler {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		return newBaseHandler(ctx, ProtoTypeTCP, &fakeGwResolver{gw: gw}, &fakeProxyProvider{}, l)
	}

	t.Run("uncached_cgnat_reaches_flow_in_filter_mode", func(t *testing.T) {
		settings.BlockMode.Store(settings.BlockModeFilter)
		l := &countingFlowListener{
			pre:  &PreMark{UID: "10123"},
			flow: &Mark{CID: "c-cgnat-filter", PIDCSV: ipn.Exit},
		}
		h := newHandler(l)
		res, undid, _, _ := h.onFlow(src, cgnatDst)
		if l.flowCalls.Load() != 1 {
			t.Fatalf("expected listener.Flow called once for uncached CGNAT, got %d", l.flowCalls.Load())
		}
		if undid {
			t.Fatalf("expected undidAlg=false for uncached literal CGNAT")
		}
		if res == nil || res.PIDCSV != ipn.Exit {
			t.Fatalf("expected PIDCSV %q, got %+v", ipn.Exit, res)
		}
	})

	t.Run("uncached_cgnat_reaches_flow_in_block_mode_none", func(t *testing.T) {
		settings.BlockMode.Store(settings.BlockModeNone)
		l := &countingFlowListener{
			pre:  &PreMark{UID: "10123"},
			flow: &Mark{CID: "c-cgnat-none", PIDCSV: ipn.Exit},
		}
		h := newHandler(l)
		res, undid, _, _ := h.onFlow(src, cgnatDst)
		if l.flowCalls.Load() != 1 {
			t.Fatalf("expected listener.Flow called once for uncached CGNAT in BlockModeNone, got %d", l.flowCalls.Load())
		}
		if undid || res == nil || res.PIDCSV != ipn.Exit {
			t.Fatalf("unexpected result undid=%t res=%+v", undid, res)
		}
	})

	t.Run("orphan_alg6_blocked_in_filter_mode_with_copy", func(t *testing.T) {
		settings.BlockMode.Store(settings.BlockModeFilter)
		l := &countingFlowListener{
			pre:  &PreMark{UID: "10123"},
			flow: &Mark{CID: "c-alg6-filter", PIDCSV: ipn.Exit},
		}
		h := newHandler(l)
		res, undid, _, _ := h.onFlow(src, alg6Dst)
		if l.flowCalls.Load() != 0 {
			t.Fatalf("expected listener.Flow skipped for orphan ALG6, got %d calls", l.flowCalls.Load())
		}
		if !undid || res == nil || res == optionsBlock || res.PIDCSV != ipn.Block {
			t.Fatalf("expected copied optionsBlock for orphan ALG6, got undid=%t res=%+v", undid, res)
		}
	})

	t.Run("orphan_alg6_exits_in_block_mode_none", func(t *testing.T) {
		settings.BlockMode.Store(settings.BlockModeNone)
		l := &countingFlowListener{
			pre:  &PreMark{UID: "10123"},
			flow: &Mark{CID: "c-alg6-none", PIDCSV: ipn.Exit},
		}
		h := newHandler(l)
		res, undid, _, _ := h.onFlow(src, alg6Dst)
		if l.flowCalls.Load() != 0 {
			t.Fatalf("expected listener.Flow skipped for orphan ALG6, got %d calls", l.flowCalls.Load())
		}
		if !undid || res == nil || res == optionsExit || res.PIDCSV != ipn.Exit {
			t.Fatalf("expected copied optionsExit for orphan ALG6 in BlockModeNone, got undid=%t res=%+v", undid, res)
		}
	})
}

type fakeHygieneIcmpResolver struct {
	dnsx.Resolver
}

func (r *fakeHygieneIcmpResolver) Gateway() dnsx.Gateway                  { return nil }
func (r *fakeHygieneIcmpResolver) IsNat64(string, netip.Addr) bool        { return false }
func (r *fakeHygieneIcmpResolver) X46(string, netip.Addr) netip.Addr      { return netip.Addr{} }
func (r *fakeHygieneIcmpResolver) IsDnsAddrPort(netip.AddrPort) bool      { return false }

type fakeHygieneIcmpProxyProvider struct {
	ipn.ProxyProvider
	lastDst netip.AddrPort
	calls   atomic.Int32
}

func (p *fakeHygieneIcmpProxyProvider) AutoActive() bool { return false }
func (p *fakeHygieneIcmpProxyProvider) ProxyTo(_ string, ipp netip.AddrPort, _, _ string, _ []string) (ipn.Proxy, error) {
	p.calls.Add(1)
	p.lastDst = ipp
	return nil, errors.New("stop before socket dial")
}

type fakeHygieneIcmpListener struct {
	Listener
	mark *Mark
}

func (l *fakeHygieneIcmpListener) Preflow(_ int32, _ int32, _, _, _ string) *PreMark {
	return &PreMark{UID: "unknown"}
}

func (l *fakeHygieneIcmpListener) Flow(_ int32, _ int32, _, _, _, _, _, _, _ string, _ bool) *Mark {
	return l.mark
}

func (l *fakeHygieneIcmpListener) Flowing(*Mark)       {}
func (l *fakeHygieneIcmpListener) Postflow(*FlowSummary) {}

func TestHandlerHygieneIcmpMarkIPGuard(t *testing.T) {
	saveFlowSettings(t)
	settings.BlockMode.Store(settings.BlockModeFilter)
	settings.Loopingback.Store(false)

	src := netip.MustParseAddrPort("10.0.0.2:1234")
	origTarget := netip.MustParseAddrPort("1.2.3.4:0")
	overrideV4 := netip.MustParseAddrPort("8.8.8.8:0")

	t.Run("same_family_override_preserved", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)

		px := &fakeHygieneIcmpProxyProvider{}
		l := &fakeHygieneIcmpListener{mark: &Mark{CID: "icmp-hygiene-same", PIDCSV: ipn.Exit, IP: "8.8.8.8"}}
		h := NewICMPHandler(ctx, &fakeHygieneIcmpResolver{}, px, l).(*icmpHandler)
		_ = h.Ping([]byte{8, 0, 0, 0, 0, 0, 0, 0}, src, origTarget)
		if px.calls.Load() != 1 || px.lastDst != overrideV4 {
			t.Fatalf("expected ProxyTo once with %v, got calls=%d dst=%v", overrideV4, px.calls.Load(), px.lastDst)
		}
	})

	t.Run("opposite_family_override_rejected", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)

		px := &fakeHygieneIcmpProxyProvider{}
		l := &fakeHygieneIcmpListener{mark: &Mark{CID: "icmp-hygiene-cross", PIDCSV: ipn.Exit, IP: "2001:db8::99"}}
		h := NewICMPHandler(ctx, &fakeHygieneIcmpResolver{}, px, l).(*icmpHandler)
		_ = h.Ping([]byte{8, 0, 0, 0, 0, 0, 0, 0}, src, origTarget)
		if px.calls.Load() != 1 || px.lastDst != origTarget {
			t.Fatalf("expected ProxyTo once with %v, got calls=%d dst=%v", origTarget, px.calls.Load(), px.lastDst)
		}
	})
}
