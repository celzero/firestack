// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package ipn

import (
	"context"
	"testing"
	"time"

	x "github.com/celzero/firestack/intra/backend"
	"github.com/celzero/firestack/intra/protect"
)

type testProxyCtl struct {
	protect.Controller
}

func (*testProxyCtl) Bind4(_, _ string, _ int) {}
func (*testProxyCtl) Bind6(_, _ string, _ int) {}
func (*testProxyCtl) Protect(_ string, _ int)  {}

type testProxyObs struct {
	x.ProxyListener
}

func (*testProxyObs) OnProxyAdded(_, _ string)   {}
func (*testProxyObs) OnProxyRemoved(_, _ string) {}
func (*testProxyObs) OnProxyUpdated(_, _ string) {}
func (*testProxyObs) OnProxyStopped(_, _ string) {}
func (*testProxyObs) OnProxiesStopped()          {}

func TestProxyForTimeoutRestored(t *testing.T) {
	if getproxytimeout != 5*time.Second {
		t.Fatalf("getproxytimeout = %v, want 5s", getproxytimeout)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	px := NewProxifier(ctx, "ip46", 1500, &testProxyCtl{}, &testProxyObs{})
	if px == nil {
		t.Fatalf("NewProxifier returned nil")
	}

	// Hold px.Lock() slightly longer than the old regressed 1s timeout
	// (minWaitPeriodSec/2), then register a non-wellknown custom proxy id.
	px.Lock()
	go func() {
		time.Sleep(1200 * time.Millisecond)
		px.p["custom-local"] = px.grounded
		px.Unlock()
	}()

	got, err := px.proxyFor("custom-local")
	if err != nil {
		t.Fatalf("proxyFor(custom-local) failed after 1.2s lock hold: %v", err)
	}
	if got != px.grounded {
		t.Fatalf("proxyFor(custom-local) = %v, want %v", got, px.grounded)
	}
}
