// Copyright (c) 2024 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package ipn

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	x "github.com/celzero/firestack/intra/backend"
	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/protect"
	"github.com/celzero/firestack/intra/settings"
)

// stubRouter embeds x.Router and returns a fresh x.RouterStats so healthy() never
// nil-derefs when inspecting LastOpen / LastOK.
type stubRouter struct {
	x.Router
}

func (r *stubRouter) Stat() *x.RouterStats {
	t := now()
	return &x.RouterStats{LastOpen: t, LastOK: t}
}

// stubProxy embeds Proxy so only the methods exercised by auto's health and
// dial paths need to be overridden.
type stubProxy struct {
	Proxy
	id     string
	status int32
	dialer protect.RDialer
}

func (p *stubProxy) ID() string              { return p.id }
func (p *stubProxy) Type() string            { return "stub" }
func (p *stubProxy) Status() int32           { return p.status }
func (p *stubProxy) Ping() bool              { return false }
func (p *stubProxy) onNotOK() (bool, bool)   { return false, false }
func (p *stubProxy) Router() x.Router        { return &stubRouter{} }
func (p *stubProxy) Dialer() protect.RDialer { return p.dialer }
func (p *stubProxy) Dial(network, addr string) (protect.Conn, error) {
	return p.dialer.Dial(network, addr)
}

// stubDialer fails immediately on any dial/listen call so tests can verify
// that canceled contexts return before dialing.
type stubDialer struct {
	protect.RDialer
	dialFn func(network, addr string) (protect.Conn, error)
	called bool
}

func (d *stubDialer) Dial(network, addr string) (protect.Conn, error) {
	d.called = true
	if d.dialFn != nil {
		return d.dialFn(network, addr)
	}
	return nil, errors.New("unexpected dial")
}

func (d *stubDialer) DialBind(network, local, remote string) (protect.Conn, error) {
	d.called = true
	return nil, errors.New("unexpected dialbind")
}

func (d *stubDialer) Announce(network, local string) (protect.PacketConn, error) {
	d.called = true
	return nil, errors.New("unexpected announce")
}

func (d *stubDialer) Accept(network, local string) (protect.Listener, error) {
	d.called = true
	return nil, errors.New("unexpected accept")
}

func (d *stubDialer) Probe(network, local string) (protect.PacketConn, error) {
	d.called = true
	return nil, errors.New("unexpected probe")
}

// stubRpnProxy embeds RpnProxy and delegates the methods exercised by auto's
// dial and health checks.
type stubRpnProxy struct {
	RpnProxy
	id     string
	status int32
	dialer protect.RDialer
}

func (p *stubRpnProxy) ID() string              { return p.id }
func (p *stubRpnProxy) Type() string            { return "stub" }
func (p *stubRpnProxy) Status() int32           { return p.status }
func (p *stubRpnProxy) Ping() bool              { return false }
func (p *stubRpnProxy) onNotOK() (bool, bool)   { return false, false }
func (p *stubRpnProxy) Router() x.Router        { return &stubRouter{} }
func (p *stubRpnProxy) Dialer() protect.RDialer { return p.dialer }
func (p *stubRpnProxy) Dial(network, addr string) (protect.Conn, error) {
	return p.dialer.Dial(network, addr)
}

// stubProvider embeds ProxyProvider and returns only the preset proxies used by
// auto.dial.
type stubProvider struct {
	ProxyProvider
	exit   Proxy
	exit64 Proxy
	win    RpnProxy
}

func (p *stubProvider) ProxyFor(id string) (Proxy, error) {
	switch id {
	case Exit:
		if p.exit != nil {
			return p.exit, nil
		}
	case Rpn64:
		if p.exit64 != nil {
			return p.exit64, nil
		}
	}
	return nil, errors.New("missing proxy " + id)
}

func (p *stubProvider) mainRpnProxyOf(id string) (RpnProxy, error) {
	if id == RpnWin && p.win != nil {
		return p.win, nil
	}
	return nil, errors.New("missing rpn proxy " + id)
}

// TestSleepWithContext verifies immediate exit on already-canceled and
// mid-sleep canceled contexts, and normal return after a short duration.
func TestSleepWithContext(t *testing.T) {
	t.Run("already canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		start := time.Now()
		err := sleepWithContext(ctx, delayForUnhealthyProxies)
		elapsed := time.Since(start)

		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if elapsed > 200*time.Millisecond {
			t.Fatalf("expected immediate return, took %v", elapsed)
		}
	})

	t.Run("canceled while sleeping", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(25*time.Millisecond, cancel)

		start := time.Now()
		err := sleepWithContext(ctx, delayForUnhealthyProxies)
		elapsed := time.Since(start)

		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
		if elapsed >= 500*time.Millisecond {
			t.Fatalf("expected cancellation well under 2s, took %v", elapsed)
		}
	})

	t.Run("completes normally", func(t *testing.T) {
		if err := sleepWithContext(context.Background(), 10*time.Millisecond); err != nil {
			t.Fatalf("expected nil error, got %v", err)
		}
	})
}

// TestAutoIfHealthyCanceledContext verifies all four *IfHealthy helpers return
// ctx.Err() immediately instead of blocking for delayForUnhealthyProxies when
// the proxy is unhealthy and ctx is canceled.
func TestAutoIfHealthyCanceledContext(t *testing.T) {
	cases := []struct {
		name string
		call func(a *auto, ctx context.Context, p Proxy) error
	}{
		{
			name: "dialIfHealthy",
			call: func(a *auto, ctx context.Context, p Proxy) error {
				c, err := a.dialIfHealthy(ctx, p, "tcp", "", "127.0.0.1:443")
				if c != nil {
					_ = c.Close()
				}
				return err
			},
		},
		{
			name: "announceIfHealthy",
			call: func(a *auto, ctx context.Context, p Proxy) error {
				c, err := a.announceIfHealthy(ctx, p, "udp", ":0")
				if c != nil {
					_ = c.Close()
				}
				return err
			},
		},
		{
			name: "acceptIfHealthy",
			call: func(a *auto, ctx context.Context, p Proxy) error {
				l, err := a.acceptIfHealthy(ctx, p, "tcp", ":0")
				if l != nil {
					_ = l.Close()
				}
				return err
			},
		},
		{
			name: "probeIfHealthy",
			call: func(a *auto, ctx context.Context, p Proxy) error {
				c, err := a.probeIfHealthy(ctx, p, "udp", ":0")
				if c != nil {
					_ = c.Close()
				}
				return err
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			d := &stubDialer{}
			p := &stubProxy{id: "unhealthy-test", status: END, dialer: d}
			a := &auto{}

			start := time.Now()
			err := tc.call(a, ctx, p)
			elapsed := time.Since(start)

			if !errors.Is(err, context.Canceled) {
				t.Fatalf("expected context.Canceled, got %v", err)
			}
			if d.called {
				t.Fatalf("expected dialer not to be called after context cancellation")
			}
			if elapsed >= 500*time.Millisecond {
				t.Fatalf("expected immediate return well under 2s, took %v", elapsed)
			}
		})
	}
}

// TestAutoDialWinPinIndexMatchesRace verifies that when the 3rd racer (win)
// wins core.Race (0-based index 2), auto pins raddr to index 2 and a
// subsequent pinned dial matches win's myidx (2) instead of returning
// errNotPinned.
func TestAutoDialWinPinIndexMatchesRace(t *testing.T) {
	prevParallel := settings.AutoDialsParallel.Swap(true)
	t.Cleanup(func() {
		settings.AutoDialsParallel.Store(prevParallel)
	})

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	dialer := &stubDialer{
		dialFn: func(_, _ string) (protect.Conn, error) {
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	}
	win := &stubRpnProxy{id: RpnWin, status: TUP, dialer: dialer}

	a := &auto{
		pxr: &stubProvider{win: win},
		exp: core.NewSieve[string, int](ctx, "ipn.a.test.exp", ttl30s),
		ba:  core.NewBarrier[bool](ctx, "ipn.a.test.bar", ttl30s),
	}
	a.status.Store(TUP)
	a.since.Store(now())

	const raddr = "203.0.113.10:443"

	// First dial: exit and exit64 are nil, so win (racer index 2) must win.
	c1, err := a.dial("tcp", "", raddr)
	if err != nil {
		t.Fatalf("first dial failed: %v", err)
	}
	if c1 != nil {
		_ = c1.Close()
	}

	pinned, ok := a.exp.Get(raddr)
	if !ok {
		t.Fatalf("expected %s to be pinned in exp sieve", raddr)
	}
	if pinned != 2 {
		t.Fatalf("expected win pin index 2 (0-based core.Race winner), got %d", pinned)
	}

	// Second dial: recent pin is 2; win's myidx must also be 2 so it succeeds.
	c2, err := a.dial("tcp", "", raddr)
	if err != nil {
		t.Fatalf("pinned dial to win failed (expected myidx=2 match): %v", err)
	}
	if c2 != nil {
		_ = c2.Close()
	}
}
