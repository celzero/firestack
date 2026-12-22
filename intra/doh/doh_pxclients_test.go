// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package doh

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	x "github.com/celzero/firestack/intra/backend"
	"github.com/celzero/firestack/intra/core"
	"github.com/celzero/firestack/intra/dnsx"
	"github.com/celzero/firestack/intra/ipn"
	"github.com/celzero/firestack/intra/protect"
)

type fakeRouter struct {
	x.Router
}

func (*fakeRouter) Via() (x.Proxy, error) { return nil, nil }

type fakeDialer struct {
	protect.RDialer
	dialFn func(network, addr string) (protect.Conn, error)
	dials  atomic.Int64
}

func (d *fakeDialer) Dial(network, addr string) (protect.Conn, error) {
	d.dials.Add(1)
	if d.dialFn != nil {
		return d.dialFn(network, addr)
	}
	return nil, errors.New("fake dial failed")
}

type fakeProxy struct {
	ipn.Proxy
	id     string
	handle uint64
	dialer *fakeDialer
}

func (p *fakeProxy) ID() string             { return p.id }
func (p *fakeProxy) Handle() uint64         { return p.handle }
func (p *fakeProxy) Status() int32          { return ipn.TOK }
func (p *fakeProxy) GetAddr() string        { return "127.0.0.1:0" }
func (p *fakeProxy) Router() x.Router       { return &fakeRouter{} }
func (p *fakeProxy) Dialer() protect.RDialer {
	if p.dialer == nil {
		return &fakeDialer{}
	}
	return p.dialer
}

type fakeProxyProvider struct {
	ipn.ProxyProvider
	mu      sync.Mutex
	proxies map[string]ipn.Proxy
	errs    map[string]error
	calls   atomic.Int64
}

func (pp *fakeProxyProvider) ProxyFor(id string) (ipn.Proxy, error) {
	pp.calls.Add(1)
	pp.mu.Lock()
	defer pp.mu.Unlock()
	if err, ok := pp.errs[id]; ok {
		return nil, err
	}
	if p, ok := pp.proxies[id]; ok {
		return p, nil
	}
	return nil, ipn.ErrProxyNotFound
}

func (pp *fakeProxyProvider) set(id string, p ipn.Proxy) {
	pp.mu.Lock()
	defer pp.mu.Unlock()
	if pp.proxies == nil {
		pp.proxies = make(map[string]ipn.Proxy)
	}
	pp.proxies[id] = p
	delete(pp.errs, id)
}

func (pp *fakeProxyProvider) setErr(id string, err error) {
	pp.mu.Lock()
	defer pp.mu.Unlock()
	if pp.errs == nil {
		pp.errs = make(map[string]error)
	}
	pp.errs[id] = err
}

type idleTrackingRT struct {
	roundTripFn func(*http.Request) (*http.Response, error)
	closed      atomic.Int64
}

func (rt *idleTrackingRT) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.roundTripFn != nil {
		return rt.roundTripFn(req)
	}
	return nil, errors.New("unexpected roundtrip")
}

func (rt *idleTrackingRT) CloseIdleConnections() {
	rt.closed.Add(1)
}

func newTestTransport(proxies ipn.ProxyProvider, relay string) *transport {
	ctx, done := context.WithCancel(context.Background())
	t := &transport{
		ctx:       ctx,
		done:      done,
		id:        "test-doh",
		typ:       dnsx.DOH,
		url:       "https://example.invalid/dns-query",
		hostname:  "example.invalid",
		port:      DohPortU16,
		tlsconfig: &tls.Config{MinVersion: tls.VersionTLS12},
		pxclients: make(map[string]*proxytransport),
		proxies:   proxies,
		relay:     relay,
		est:       core.NewP50Estimator(ctx),
	}
	// Prevent background purge goroutine from interfering with deterministic tests
	// unless a test explicitly resets lastpurge to 0.
	t.lastpurge.Store(time.Now().UnixMilli())
	return t
}

func TestHttpClientsFor_CacheReuse(t *testing.T) {
	t.Run("direct pid hit", func(t *testing.T) {
		p1 := &fakeProxy{id: "p1", handle: 1, dialer: &fakeDialer{}}
		pp := &fakeProxyProvider{proxies: map[string]ipn.Proxy{"p1": p1}}
		tr := newTestTransport(pp, "")

		_, c1, gp1, err := tr.httpClientsFor("p1")
		if err != nil {
			t.Fatalf("first httpClientsFor failed: %v", err)
		}
		_, c2, gp2, err := tr.httpClientsFor("p1")
		if err != nil {
			t.Fatalf("second httpClientsFor failed: %v", err)
		}
		if c1 == nil || c1 != c2 {
			t.Fatalf("expected cached *http.Client reuse, got c1=%p c2=%p", c1, c2)
		}
		if gp1 != p1 || gp2 != p1 {
			t.Fatalf("expected proxy p1, got gp1=%v gp2=%v", gp1, gp2)
		}
		if got := pp.calls.Load(); got != 2 {
			t.Fatalf("expected 2 ProxyFor calls, got %d", got)
		}
		if len(tr.pxclients) != 1 {
			t.Fatalf("expected 1 cache entry, got %d", len(tr.pxclients))
		}
	})

	t.Run("relay overrides requested pid", func(t *testing.T) {
		relay := &fakeProxy{id: "relay1", handle: 2, dialer: &fakeDialer{}}
		pp := &fakeProxyProvider{proxies: map[string]ipn.Proxy{"relay1": relay}}
		tr := newTestTransport(pp, "relay1")

		_, c1, gp1, err := tr.httpClientsFor("Base")
		if err != nil {
			t.Fatalf("first relayed httpClientsFor failed: %v", err)
		}
		_, c2, gp2, err := tr.httpClientsFor("Exit")
		if err != nil {
			t.Fatalf("second relayed httpClientsFor failed: %v", err)
		}
		if c1 == nil || c1 != c2 {
			t.Fatalf("expected relayed client reuse, got c1=%p c2=%p", c1, c2)
		}
		if gp1 != relay || gp2 != relay {
			t.Fatalf("expected relay proxy, got gp1=%v gp2=%v", gp1, gp2)
		}
		if got := pp.calls.Load(); got != 2 {
			t.Fatalf("expected 2 ProxyFor calls for relayed transport, got %d", got)
		}
		if len(tr.pxclients) != 1 || tr.pxclients["relay1"] == nil {
			t.Fatalf("expected single cache entry keyed by relay1, got %v", tr.pxclients)
		}
	})

	t.Run("aliased pid resolves to canonical proxy ID", func(t *testing.T) {
		wg := &fakeProxy{id: "wg0", handle: 3, dialer: &fakeDialer{}}
		pp := &fakeProxyProvider{proxies: map[string]ipn.Proxy{"alias": wg, "wg0": wg}}
		tr := newTestTransport(pp, "")

		_, c1, gp1, err := tr.httpClientsFor("alias")
		if err != nil {
			t.Fatalf("first aliased httpClientsFor failed: %v", err)
		}
		_, c2, gp2, err := tr.httpClientsFor("alias")
		if err != nil {
			t.Fatalf("second aliased httpClientsFor failed: %v", err)
		}
		if c1 == nil || c1 != c2 {
			t.Fatalf("expected aliased client reuse, got c1=%p c2=%p", c1, c2)
		}
		if gp1 != wg || gp2 != wg {
			t.Fatalf("expected resolved proxy wg0, got gp1=%v gp2=%v", gp1, gp2)
		}
		if len(tr.pxclients) != 1 || tr.pxclients["wg0"] == nil {
			t.Fatalf("expected single cache entry keyed by wg0, got %v", tr.pxclients)
		}
	})

	t.Run("nil pxclients entry does not panic", func(t *testing.T) {
		p1 := &fakeProxy{id: "p1", handle: 4, dialer: &fakeDialer{}}
		pp := &fakeProxyProvider{proxies: map[string]ipn.Proxy{"p1": p1}}
		tr := newTestTransport(pp, "")
		tr.pxclients["p1"] = nil

		_, c1, _, err := tr.httpClientsFor("p1")
		if err != nil {
			t.Fatalf("httpClientsFor failed on nil entry: %v", err)
		}
		if c1 == nil {
			t.Fatal("expected non-nil client")
		}
	})
}

func TestCloseIdleConnectionsAndStop(t *testing.T) {
	t.Run("updateHttpClientsFor refreshes proxy and closes only replaced clients", func(t *testing.T) {
		p1 := &fakeProxy{id: "p1", handle: 10, dialer: &fakeDialer{}}
		p2 := &fakeProxy{id: "p1", handle: 11, dialer: &fakeDialer{}}
		tr := newTestTransport(nil, "")

		rtC1 := &idleTrackingRT{}
		rtC31 := &idleTrackingRT{}
		c1 := &http.Client{Transport: rtC1}
		c31 := &http.Client{Transport: rtC31}
		tr.updateHttpClientsFor(p1, c1, c31)

		// Updating c3 with same c1 must not close c1's idle connections.
		rtC32 := &idleTrackingRT{}
		c32 := &http.Client{Transport: rtC32}
		tr.updateHttpClientsFor(p2, c1, c32)

		if got := rtC1.closed.Load(); got != 0 {
			t.Fatalf("expected unchanged c1 not to close idle conns, got %d", got)
		}
		if got := rtC31.closed.Load(); got != 1 {
			t.Fatalf("expected replaced c31 to close idle conns once, got %d", got)
		}
		if got := rtC32.closed.Load(); got != 0 {
			t.Fatalf("expected active c32 not to close idle conns, got %d", got)
		}
		if pt := tr.pxclients["p1"]; pt == nil || pt.p != p2 {
			t.Fatalf("expected pt.p to be updated to refreshed proxy p2, got %v", pt)
		}

		// Replacing c1 closes c1's idle connections.
		rtC2 := &idleTrackingRT{}
		c2 := &http.Client{Transport: rtC2}
		tr.updateHttpClientsFor(p2, c2, nil)
		if got := rtC1.closed.Load(); got != 1 {
			t.Fatalf("expected replaced c1 to close idle conns once, got %d", got)
		}
	})

	t.Run("purgeProxyClients closes idle connections on eviction", func(t *testing.T) {
		pGone := &fakeProxy{id: "gone", handle: 20}
		pOld := &fakeProxy{id: "swap", handle: 21}
		pNew := &fakeProxy{id: "swap", handle: 22}
		pKeep := &fakeProxy{id: "keep", handle: 23}

		pp := &fakeProxyProvider{}
		pp.setErr("gone", ipn.ErrProxyNotFound)
		pp.set("swap", pNew)
		pp.set("keep", pKeep)

		tr := newTestTransport(pp, "")
		tr.lastpurge.Store(0)

		rtGoneC, rtGoneC3 := &idleTrackingRT{}, &idleTrackingRT{}
		rtSwapC, rtSwapC3 := &idleTrackingRT{}, &idleTrackingRT{}
		rtKeepC := &idleTrackingRT{}

		tr.pxclients["gone"] = &proxytransport{
			p:  pGone,
			c:  &http.Client{Transport: rtGoneC},
			c3: &http.Client{Transport: rtGoneC3},
		}
		tr.pxclients["swap"] = &proxytransport{
			p:  pOld,
			c:  &http.Client{Transport: rtSwapC},
			c3: &http.Client{Transport: rtSwapC3},
		}
		tr.pxclients["keep"] = &proxytransport{
			p: pKeep,
			c: &http.Client{Transport: rtKeepC},
		}

		tr.purgeProxyClients()

		if rtGoneC.closed.Load() != 1 || rtGoneC3.closed.Load() != 1 {
			t.Fatalf("expected evicted gone clients to close idle conns: c=%d c3=%d",
				rtGoneC.closed.Load(), rtGoneC3.closed.Load())
		}
		if rtSwapC.closed.Load() != 1 || rtSwapC3.closed.Load() != 1 {
			t.Fatalf("expected swapped clients to close idle conns: c=%d c3=%d",
				rtSwapC.closed.Load(), rtSwapC3.closed.Load())
		}
		if rtKeepC.closed.Load() != 0 {
			t.Fatalf("expected kept client not to close idle conns, got %d", rtKeepC.closed.Load())
		}
		if len(tr.pxclients) != 1 || tr.pxclients["keep"] == nil {
			t.Fatalf("expected only keep entry remaining, got %v", tr.pxclients)
		}
	})

	t.Run("Stop clears pxclients and closes idle connections", func(t *testing.T) {
		p1 := &fakeProxy{id: "p1", handle: 30}
		tr := newTestTransport(nil, "")
		rtC, rtC3 := &idleTrackingRT{}, &idleTrackingRT{}
		tr.pxclients["p1"] = &proxytransport{
			p:  p1,
			c:  &http.Client{Transport: rtC},
			c3: &http.Client{Transport: rtC3},
		}

		if err := tr.Stop(); err != nil {
			t.Fatalf("Stop returned error: %v", err)
		}
		if rtC.closed.Load() != 1 || rtC3.closed.Load() != 1 {
			t.Fatalf("expected Stop to close idle conns: c=%d c3=%d",
				rtC.closed.Load(), rtC3.closed.Load())
		}
		if len(tr.pxclients) != 0 {
			t.Fatalf("expected Stop to clear pxclients, got %d entries", len(tr.pxclients))
		}
	})
}

func TestPurgeProxyClients_NilSafety(t *testing.T) {
	t.Run("nil proxies provider deletes nil entries without panicking", func(t *testing.T) {
		tr := newTestTransport(nil, "")
		tr.lastpurge.Store(0)

		rtNilProxy := &idleTrackingRT{}
		rtValid := &idleTrackingRT{}
		tr.pxclients["nil-entry"] = nil
		tr.pxclients["nil-proxy"] = &proxytransport{
			p: nil,
			c: &http.Client{Transport: rtNilProxy},
		}
		tr.pxclients["valid"] = &proxytransport{
			p: &fakeProxy{id: "valid", handle: 40},
			c: &http.Client{Transport: rtValid},
		}

		tr.purgeProxyClients()

		if _, exists := tr.pxclients["nil-entry"]; exists {
			t.Fatal("expected nil-entry to be deleted")
		}
		if _, exists := tr.pxclients["nil-proxy"]; exists {
			t.Fatal("expected nil-proxy entry to be deleted")
		}
		if rtNilProxy.closed.Load() != 1 {
			t.Fatalf("expected nil-proxy client idle conns closed, got %d", rtNilProxy.closed.Load())
		}
		if _, exists := tr.pxclients["valid"]; !exists {
			t.Fatal("expected valid entry to be retained when t.proxies is nil")
		}
		if rtValid.closed.Load() != 0 {
			t.Fatalf("expected valid client not closed, got %d", rtValid.closed.Load())
		}
	})

	t.Run("non-nil proxies provider deletes nil entry instead of skipping", func(t *testing.T) {
		p := &fakeProxy{id: "ok", handle: 41}
		pp := &fakeProxyProvider{proxies: map[string]ipn.Proxy{"ok": p}}
		tr := newTestTransport(pp, "")
		tr.lastpurge.Store(0)

		tr.pxclients["nil-entry"] = nil
		tr.pxclients["ok"] = &proxytransport{p: p, c: &http.Client{Transport: &idleTrackingRT{}}}

		tr.purgeProxyClients()

		if _, exists := tr.pxclients["nil-entry"]; exists {
			t.Fatal("expected nil-entry to be deleted")
		}
		if _, exists := tr.pxclients["ok"]; !exists {
			t.Fatal("expected ok entry to remain")
		}
	})
}

func TestMultifetch_ConcurrentECHRetryNoMutation(t *testing.T) {
	px := &fakeProxy{id: "p1", handle: 50, dialer: &fakeDialer{}}
	pp := &fakeProxyProvider{proxies: map[string]ipn.Proxy{"p1": px}}
	tr := newTestTransport(pp, "")

	origList := []byte{1, 2, 3}
	retryList := []byte{9, 8, 7}
	origCfg := &tls.Config{
		MinVersion:                     tls.VersionTLS13,
		EncryptedClientHelloConfigList: bytes.Clone(origList),
	}
	tr.echconfig.Store(origCfg)

	echRT := &idleTrackingRT{
		roundTripFn: func(req *http.Request) (*http.Response, error) {
			return nil, &tls.ECHRejectionError{RetryConfigList: bytes.Clone(retryList)}
		},
	}
	fallbackRT := &idleTrackingRT{
		roundTripFn: func(req *http.Request) (*http.Response, error) {
			return nil, errors.New("fallback done")
		},
	}
	origC3 := &http.Client{Transport: echRT}
	origC0 := &http.Client{Transport: fallbackRT}
	tr.pxclients["p1"] = &proxytransport{
		p:  px,
		c:  origC0,
		c3: origC3,
	}

	const workers = 16
	var wg sync.WaitGroup
	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			req, err := http.NewRequest(http.MethodPost, tr.url, nil)
			if err != nil {
				t.Errorf("failed to build request: %v", err)
				return
			}
			_, _, _, _ = tr.multifetch(req, "p1")
		}()
	}
	wg.Wait()

	if !bytes.Equal(origCfg.EncryptedClientHelloConfigList, origList) {
		t.Fatalf("shared origCfg mutated: got %v want %v", origCfg.EncryptedClientHelloConfigList, origList)
	}
	if origC3.Transport != echRT {
		t.Fatal("shared origC3.Transport was mutated in place")
	}
	curCfg := tr.echconfig.Load()
	if curCfg == nil || curCfg == origCfg {
		t.Fatalf("expected cloned echconfig stored, got cur=%p orig=%p", curCfg, origCfg)
	}
	if !bytes.Equal(curCfg.EncryptedClientHelloConfigList, retryList) {
		t.Fatalf("expected updated echconfig list %v, got %v", retryList, curCfg.EncryptedClientHelloConfigList)
	}
	if got := tr.echrejects.Load(); got == 0 {
		t.Fatal("expected at least one recorded ECH rejection")
	}
}
