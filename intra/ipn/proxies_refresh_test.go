// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package ipn

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	x "github.com/celzero/firestack/intra/backend"
	"github.com/celzero/firestack/intra/protect"
)

type refreshTestProxyCtl struct {
	protect.Controller
}

func (*refreshTestProxyCtl) Bind4(_, _ string, _ int) {}
func (*refreshTestProxyCtl) Bind6(_, _ string, _ int) {}
func (*refreshTestProxyCtl) Protect(_ string, _ int)  {}

type refreshTestProxyObs struct {
	x.ProxyListener
}

func (*refreshTestProxyObs) OnProxyAdded(_, _ string)   {}
func (*refreshTestProxyObs) OnProxyRemoved(_, _ string) {}
func (*refreshTestProxyObs) OnProxyUpdated(_, _ string) {}
func (*refreshTestProxyObs) OnProxyStopped(_, _ string) {}
func (*refreshTestProxyObs) OnProxiesStopped()          {}

type refreshTrackingProxy struct {
	*fakeProxy
	status atomic.Int32
	calls  atomic.Int32
	err    error
	wg     *sync.WaitGroup
}

func (p *refreshTrackingProxy) Status() int32 {
	return p.status.Load()
}

func (p *refreshTrackingProxy) Refresh() error {
	p.calls.Add(1)
	if p.wg != nil {
		defer p.wg.Done()
	}
	return p.err
}

func TestRefreshProxiesSkipsPausedAndHandlesPausedRace(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	px := NewProxifier(ctx, "ip46", 1500, &refreshTestProxyCtl{}, &refreshTestProxyObs{})
	if px == nil {
		t.Fatalf("NewProxifier returned nil")
	}

	var wg sync.WaitGroup
	wg.Add(2)

	paused := &refreshTrackingProxy{
		fakeProxy: &fakeProxy{id: "wg-paused"},
	}
	paused.status.Store(TPU)
	paused.err = errProxyPaused

	active := &refreshTrackingProxy{
		fakeProxy: &fakeProxy{id: "wg-active"},
		wg:        &wg,
	}
	active.status.Store(TOK)

	raced := &refreshTrackingProxy{
		fakeProxy: &fakeProxy{id: "wg-raced"},
		err:       errProxyPaused,
		wg:        &wg,
	}
	raced.status.Store(TOK)

	px.Lock()
	px.p[paused.ID()] = paused
	px.p[active.ID()] = active
	px.p[raced.ID()] = raced
	px.Unlock()

	refreshed := px.RefreshProxies()

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for Refresh goroutines")
	}

	if got := paused.calls.Load(); got != 0 {
		t.Fatalf("paused proxy Refresh called %d times, want 0", got)
	}
	if got := active.calls.Load(); got != 1 {
		t.Fatalf("active proxy Refresh called %d times, want 1", got)
	}
	if got := raced.calls.Load(); got != 1 {
		t.Fatalf("raced proxy Refresh called %d times, want 1", got)
	}

	if strings.Contains(refreshed, paused.ID()) {
		t.Fatalf("RefreshProxies() = %q, should exclude paused proxy %q", refreshed, paused.ID())
	}
	if !strings.Contains(refreshed, active.ID()) || !strings.Contains(refreshed, raced.ID()) {
		t.Fatalf("RefreshProxies() = %q, want both %q and %q", refreshed, active.ID(), raced.ID())
	}
}
