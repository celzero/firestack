// Copyright (c) 2024 RethinkDNS and its authors.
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/celzero/firestack/intra/backend"
	"github.com/celzero/firestack/intra/dialers"
	"github.com/celzero/firestack/intra/dnsx"
	"github.com/celzero/firestack/intra/ipn"
	"github.com/celzero/firestack/intra/protect"
	"github.com/celzero/firestack/intra/settings"
)

// saveRoutingGlobals snapshots global dialer and settings state and restores them via t.Cleanup.
func saveRoutingGlobals(t *testing.T) {
	t.Helper()
	origProto := dialers.IPChanges().Load()
	origPt := settings.PtMode.Load()
	origPF := settings.PortForward.Load()
	origEIM := settings.EndpointIndependentMapping.Load()

	t.Cleanup(func() {
		// dialers.IPProtos also restores settings.IPProto / HappyEyeballs().
		dialers.IPProtos(origProto)
		settings.PtMode.Store(origPt)
		settings.PortForward.Store(origPF)
		settings.EndpointIndependentMapping.Store(origEIM)
	})
}

// fakeRoutingResolver implements the subset of dnsx.Resolver used by routing helpers.
type fakeRoutingResolver struct {
	dnsx.Resolver
	x46Calls  atomic.Int32
	x46Fn     func(id string, ip4 netip.Addr) netip.Addr
	isNat64Fn func(id string, ip6 netip.Addr) bool
}

func (f *fakeRoutingResolver) X46(id string, ip4 netip.Addr) netip.Addr {
	f.x46Calls.Add(1)
	if f.x46Fn != nil {
		return f.x46Fn(id, ip4)
	}
	if !ip4.Is4() {
		return netip.Addr{}
	}
	b := ip4.As4()
	// Well-known NAT64 prefix 64:ff9b::/96 (RFC 6052).
	return netip.AddrFrom16([16]byte{
		0x00, 0x64, 0xff, 0x9b,
		0, 0, 0, 0,
		0, 0, 0, 0,
		b[0], b[1], b[2], b[3],
	})
}

func (f *fakeRoutingResolver) IsNat64(id string, ip6 netip.Addr) bool {
	if f.isNat64Fn != nil {
		return f.isNat64Fn(id, ip6)
	}
	return false
}

// fakeRoutingRouter implements the subset of backend.Router used by tcpHandler.handle.
type fakeRoutingRouter struct {
	backend.Router
	containsCalls atomic.Int32
	lastWho       string
	lastPrefix    string
	containsRet   bool
}

func (f *fakeRoutingRouter) Contains(who, ipprefix string) bool {
	f.containsCalls.Add(1)
	f.lastWho = who
	f.lastPrefix = ipprefix
	return f.containsRet
}

func (f *fakeRoutingRouter) Via() (backend.Proxy, error) {
	return nil, nil
}

// fakeRoutingDialer implements the subset of protect.RDialer used by UDP/TCP dialing tests.
type fakeRoutingDialer struct {
	protect.RDialer
	dialCalls     atomic.Int32
	dialBindCalls atomic.Int32
	lastNet       string
	lastLocal     string
	lastRemote    string
	dialFn        func(network, addr string) (protect.Conn, error)
	dialBindFn    func(network, local, remote string) (protect.Conn, error)
}

func (f *fakeRoutingDialer) Dial(network, addr string) (protect.Conn, error) {
	f.dialCalls.Add(1)
	f.lastNet = network
	f.lastRemote = addr
	if f.dialFn != nil {
		return f.dialFn(network, addr)
	}
	return nil, errors.New("fake dial error")
}

func (f *fakeRoutingDialer) DialBind(network, local, remote string) (protect.Conn, error) {
	f.dialBindCalls.Add(1)
	f.lastNet = network
	f.lastLocal = local
	f.lastRemote = remote
	if f.dialBindFn != nil {
		return f.dialBindFn(network, local, remote)
	}
	return nil, errors.New("fake dialbind error")
}

// fakeRoutingProxy implements the subset of ipn.Proxy used by UDP/TCP routing tests.
type fakeRoutingProxy struct {
	ipn.Proxy
	id     string
	viaID  string
	dialer protect.RDialer
	router backend.Router
}

func (p *fakeRoutingProxy) ID() string              { return p.id }
func (p *fakeRoutingProxy) Via() (ipn.Proxy, error) { return nil, nil }
func (p *fakeRoutingProxy) Dialer() protect.RDialer { return p.dialer }
func (p *fakeRoutingProxy) Router() backend.Router  { return p.router }

// dummyProtectConn is a minimal in-memory protect.Conn for fake dialers (zero network I/O).
type dummyProtectConn struct{}

func (dummyProtectConn) Read([]byte) (int, error)         { return 0, nil }
func (dummyProtectConn) Write(b []byte) (int, error)      { return len(b), nil }
func (dummyProtectConn) Close() error                     { return nil }
func (dummyProtectConn) LocalAddr() net.Addr              { return &net.UDPAddr{} }
func (dummyProtectConn) RemoteAddr() net.Addr             { return &net.UDPAddr{} }
func (dummyProtectConn) SetDeadline(time.Time) error      { return nil }
func (dummyProtectConn) SetReadDeadline(time.Time) error  { return nil }
func (dummyProtectConn) SetWriteDeadline(time.Time) error { return nil }

func TestFilterFamilyForDialing(t *testing.T) {
	saveRoutingGlobals(t)

	v4 := netip.MustParseAddr("1.2.3.4")
	v6 := netip.MustParseAddr("2001:db8::1")
	nat64v4 := netip.MustParseAddr("64:ff9b::1.2.3.4")

	t.Run("only6_v4only_PtModeAuto_synthesizes_v6", func(t *testing.T) {
		dialers.IPProtos(settings.IP6)
		settings.PtMode.Store(settings.PtModeAuto)
		r := &fakeRoutingResolver{}

		inc, exc, excInc := filterFamilyForDialing(r, "1.2.3.4")
		if excInc {
			t.Fatalf("expected excludedIsIncluded=false, got true")
		}
		if got := r.x46Calls.Load(); got != 1 {
			t.Fatalf("expected X46 called 1 time, got %d", got)
		}
		if len(inc) != 1 || inc[0] != nat64v4 {
			t.Fatalf("expected included=[%v], got %v", nat64v4, inc)
		}
		if len(exc) != 1 || exc[0] != v4 {
			t.Fatalf("expected excluded=[%v], got %v", v4, exc)
		}
	})

	t.Run("only6_v4only_PtModeNone_failopen_raw_v4", func(t *testing.T) {
		dialers.IPProtos(settings.IP6)
		settings.PtMode.Store(settings.PtModeNone)
		r := &fakeRoutingResolver{}

		inc, exc, excInc := filterFamilyForDialing(r, "1.2.3.4")
		if !excInc {
			t.Fatalf("expected excludedIsIncluded=true, got false")
		}
		if got := r.x46Calls.Load(); got != 0 {
			t.Fatalf("expected X46 called 0 times, got %d", got)
		}
		if len(inc) != 1 || inc[0] != v4 {
			t.Fatalf("expected included=[%v], got %v", v4, inc)
		}
		if len(exc) != 0 {
			t.Fatalf("expected excluded empty, got %v", exc)
		}
	})

	t.Run("v4only_v6only_failopen_raw_v6", func(t *testing.T) {
		dialers.IPProtos(settings.IP4)
		settings.PtMode.Store(settings.PtModeAuto)
		r := &fakeRoutingResolver{}

		inc, exc, excInc := filterFamilyForDialing(r, "2001:db8::1")
		if !excInc {
			t.Fatalf("expected excludedIsIncluded=true, got false")
		}
		if got := r.x46Calls.Load(); got != 0 {
			t.Fatalf("expected X46 called 0 times, got %d", got)
		}
		if len(inc) != 1 || inc[0] != v6 {
			t.Fatalf("expected included=[%v], got %v", v6, inc)
		}
		if len(exc) != 0 {
			t.Fatalf("expected excluded empty, got %v", exc)
		}
	})

	t.Run("only6_native_v6_and_v4_no_X46", func(t *testing.T) {
		dialers.IPProtos(settings.IP6)
		settings.PtMode.Store(settings.PtModeAuto)
		r := &fakeRoutingResolver{}

		inc, exc, excInc := filterFamilyForDialing(r, "2001:db8::1,1.2.3.4")
		if excInc {
			t.Fatalf("expected excludedIsIncluded=false, got true")
		}
		if got := r.x46Calls.Load(); got != 0 {
			t.Fatalf("expected X46 called 0 times when native v6 present, got %d", got)
		}
		if len(inc) != 1 || inc[0] != v6 {
			t.Fatalf("expected included=[%v], got %v", v6, inc)
		}
		if len(exc) != 1 || exc[0] != v4 {
			t.Fatalf("expected excluded=[%v], got %v", v4, exc)
		}
	})

	t.Run("mapped_v4_in_v6_normalized_to_v4", func(t *testing.T) {
		dialers.IPProtos(settings.IP4)
		settings.PtMode.Store(settings.PtModeAuto)
		r := &fakeRoutingResolver{}

		inc, exc, excInc := filterFamilyForDialing(r, "::ffff:1.2.3.4")
		if excInc {
			t.Fatalf("expected excludedIsIncluded=false, got true")
		}
		if len(inc) != 1 || inc[0] != v4 || inc[0].Is4In6() {
			t.Fatalf("expected unmapped IPv4 [%v], got %v", v4, inc)
		}
		if len(exc) != 0 {
			t.Fatalf("expected excluded empty, got %v", exc)
		}

		// On only6 + PtModeAuto, ::ffff:1.2.3.4 must be unmapped to v4 (not treated as native v6).
		dialers.IPProtos(settings.IP6)
		inc6, exc6, excInc6 := filterFamilyForDialing(r, "::ffff:1.2.3.4")
		if excInc6 {
			t.Fatalf("expected excludedIsIncluded=false on only6, got true")
		}
		if len(inc6) != 1 || inc6[0] != nat64v4 {
			t.Fatalf("expected synthesized [%v] on only6, got %v", nat64v4, inc6)
		}
		if len(exc6) != 1 || exc6[0] != v4 {
			t.Fatalf("expected unmapped excluded [%v], got %v", v4, exc6)
		}
	})
}

func TestFailSafeOrderingAndNoDoubleX46(t *testing.T) {
	saveRoutingGlobals(t)

	const iters = 50
	orig4 := netip.MustParseAddrPort("9.9.9.9:443")
	orig6 := netip.MustParseAddrPort("[2001:db8::9]:443")

	for iter := 0; iter < iters; iter++ {
		// 1. v4-only + 2 v4 + 2 v6: both v4s always precede fail-safe v6.
		dialers.IPProtos(settings.IP4)
		settings.PtMode.Store(settings.PtModeAuto)
		r := &fakeRoutingResolver{}
		bh := &baseHandler{resolver: r}

		filtered, _, _ := bh.filterFamilyForDialingWithFailSafe("1.1.1.1,2.2.2.2,2001:db8::1,2001:db8::2")
		out := makeIPPorts(r, filtered, orig4, false, 0)
		if len(out) != 3 {
			t.Fatalf("iter %d (v4-only): expected 3 targets, got %d: %v", iter, len(out), out)
		}
		if !out[0].Addr().Is4() || !out[1].Addr().Is4() || !out[2].Addr().Is6() {
			t.Fatalf("iter %d (v4-only): expected [v4, v4, v6], got %v", iter, out)
		}

		// 2. only6 + 2 native v6 + 2 v4 + PtModeAuto:
		// both native v6s always precede X46 and raw v4; X46 always precedes raw v4.
		dialers.IPProtos(settings.IP6)
		settings.PtMode.Store(settings.PtModeAuto)
		r = &fakeRoutingResolver{}
		bh = &baseHandler{resolver: r}

		filtered, _, _ = bh.filterFamilyForDialingWithFailSafe("2001:db8::1,2001:db8::2,1.1.1.1,2.2.2.2")
		out = makeIPPorts(r, filtered, orig6, false, 0)
		if len(out) != 4 {
			t.Fatalf("iter %d (only6 native+v4): expected 4 targets, got %d: %v", iter, len(out), out)
		}
		isNat64 := func(a netip.Addr) bool {
			return a == netip.MustParseAddr("64:ff9b::1.1.1.1") || a == netip.MustParseAddr("64:ff9b::2.2.2.2")
		}
		if isNat64(out[0].Addr()) || !out[0].Addr().Is6() || isNat64(out[1].Addr()) || !out[1].Addr().Is6() {
			t.Fatalf("iter %d (only6 native+v4): expected 2 native v6s first, got %v", iter, out)
		}
		if !isNat64(out[2].Addr()) {
			t.Fatalf("iter %d (only6 native+v4): expected X46 at index 2, got %v", iter, out)
		}
		if !out[3].Addr().Is4() {
			t.Fatalf("iter %d (only6 native+v4): expected raw v4 at index 3, got %v", iter, out)
		}

		// 3. only6 + 2 v4-only + PtModeAuto (full filterFamilyForDialingWithFailSafe -> makeIPPorts):
		// zero duplicate NAT64 IPv6 entries, NAT64 IPv6s first, raw IPv4 fallback preserved last.
		dialers.IPProtos(settings.IP6)
		settings.PtMode.Store(settings.PtModeAuto)
		r = &fakeRoutingResolver{}
		bh = &baseHandler{resolver: r}

		filtered, _, _ = bh.filterFamilyForDialingWithFailSafe("1.1.1.1,2.2.2.2")
		out = makeIPPorts(r, filtered, orig4, false, 0)
		if len(out) != 3 {
			t.Fatalf("iter %d (only6 v4-only): expected 3 unique targets (2 nat64 + 1 raw v4), got %d: %v", iter, len(out), out)
		}
		seen := make(map[netip.AddrPort]bool, len(out))
		for _, ap := range out {
			if seen[ap] {
				t.Fatalf("iter %d (only6 v4-only): duplicate entry %v in %v", iter, ap, out)
			}
			seen[ap] = true
		}
		if !isNat64(out[0].Addr()) || !isNat64(out[1].Addr()) || !out[2].Addr().Is4() {
			t.Fatalf("iter %d (only6 v4-only): expected [nat64, nat64, raw v4], got %v", iter, out)
		}

		// 4. only6 + 2 v4-only + PtModeNone: X46 called 0 times, raw IPv4s returned.
		dialers.IPProtos(settings.IP6)
		settings.PtMode.Store(settings.PtModeNone)
		r = &fakeRoutingResolver{}
		bh = &baseHandler{resolver: r}

		filtered, _, _ = bh.filterFamilyForDialingWithFailSafe("1.1.1.1,2.2.2.2")
		out = makeIPPorts(r, filtered, orig4, false, 0)
		if got := r.x46Calls.Load(); got != 0 {
			t.Fatalf("iter %d (PtModeNone): expected X46 called 0 times, got %d", iter, got)
		}
		if len(out) != 2 || !out[0].Addr().Is4() || !out[1].Addr().Is4() {
			t.Fatalf("iter %d (PtModeNone): expected 2 raw v4s, got %v", iter, out)
		}

		// 5. dual-stack (IP46) + 2 v4 + 2 v6:
		// origipp v4 -> v4s always precede v6s; origipp v6 -> v6s always precede v4s.
		dialers.IPProtos(settings.IP46)
		settings.PtMode.Store(settings.PtModeAuto)
		r = &fakeRoutingResolver{}
		bh = &baseHandler{resolver: r}

		filtered, _, _ = bh.filterFamilyForDialingWithFailSafe("1.1.1.1,2.2.2.2,2001:db8::1,2001:db8::2")
		outV4Pref := makeIPPorts(r, filtered, orig4, false, 0)
		if len(outV4Pref) != 4 || !outV4Pref[0].Addr().Is4() || !outV4Pref[1].Addr().Is4() || !outV4Pref[2].Addr().Is6() || !outV4Pref[3].Addr().Is6() {
			t.Fatalf("iter %d (dual-stack v4 orig): expected [v4, v4, v6, v6], got %v", iter, outV4Pref)
		}
		outV6Pref := makeIPPorts(r, filtered, orig6, false, 0)
		if len(outV6Pref) != 4 || !outV6Pref[0].Addr().Is6() || !outV6Pref[1].Addr().Is6() || !outV6Pref[2].Addr().Is4() || !outV6Pref[3].Addr().Is4() {
			t.Fatalf("iter %d (dual-stack v6 orig): expected [v6, v6, v4, v4], got %v", iter, outV6Pref)
		}

		// 6. dual-stack + local NAT64 origipp + v4-only realips + maybeIncludeOrig=false:
		// returns v4 only, never local NAT64 origipp.
		localNat64Orig := netip.MustParseAddrPort("[64:ff9b:1:fffe::102:304]:443")
		filtered, _, _ = bh.filterFamilyForDialingWithFailSafe("1.2.3.4")
		out = makeIPPorts(r, filtered, localNat64Orig, false, 0)
		if len(out) != 1 || out[0] != netip.MustParseAddrPort("1.2.3.4:443") {
			t.Fatalf("iter %d (local nat64 orig): expected [1.2.3.4:443], got %v", iter, out)
		}

		// 7. only6 + origipp=1.2.3.4:443 + ips=[2001:db8::1] + maybeIncludeOrig=true + PtModeAuto:
		// [64:ff9b::1.2.3.4]:443 at index 0, [2001:db8::1]:443 next, 1.2.3.4:443 raw fallback preserved.
		dialers.IPProtos(settings.IP6)
		settings.PtMode.Store(settings.PtModeAuto)
		out = makeIPPorts(r, []netip.Addr{netip.MustParseAddr("2001:db8::1")}, netip.MustParseAddrPort("1.2.3.4:443"), true, 0)
		want0 := netip.MustParseAddrPort("[64:ff9b::1.2.3.4]:443")
		want1 := netip.MustParseAddrPort("[2001:db8::1]:443")
		want2 := netip.MustParseAddrPort("1.2.3.4:443")
		if len(out) != 3 || out[0] != want0 || out[1] != want1 || out[2] != want2 {
			t.Fatalf("iter %d (includeOrig only6): expected [%v %v %v], got %v", iter, want0, want1, want2, out)
		}

		// 8. v4-only + PtModeForce46 + ips=[1.2.3.4, 5.6.7.8] (cap=0):
		// both X46 v6s first, both raw v4s second (4 total, not truncated to 2).
		dialers.IPProtos(settings.IP4)
		settings.PtMode.Store(settings.PtModeForce46)
		out = makeIPPorts(r, []netip.Addr{netip.MustParseAddr("1.2.3.4"), netip.MustParseAddr("5.6.7.8")}, orig4, false, 0)
		if len(out) != 4 || !out[0].Addr().Is6() || !out[1].Addr().Is6() || !out[2].Addr().Is4() || !out[3].Addr().Is4() {
			t.Fatalf("iter %d (force46): expected [v6, v6, v4, v4], got %v", iter, out)
		}

		// 9. oneRealIPPort (cap=1):
		// empty realips on only6 + PtModeAuto returns origipp46; [v6, v4] on v4-only returns v4.
		dialers.IPProtos(settings.IP6)
		settings.PtMode.Store(settings.PtModeAuto)
		gotOne := bh.oneRealIPPort(nil, netip.MustParseAddrPort("1.2.3.4:443"), false)
		if gotOne != want0 {
			t.Fatalf("iter %d (oneRealIPPort empty on only6): expected %v, got %v", iter, want0, gotOne)
		}

		dialers.IPProtos(settings.IP4)
		settings.PtMode.Store(settings.PtModeAuto)
		gotOne = bh.oneRealIPPort([]netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("1.2.3.4")}, orig4, false)
		if gotOne != netip.MustParseAddrPort("1.2.3.4:443") {
			t.Fatalf("iter %d (oneRealIPPort [v6,v4] on v4-only): expected 1.2.3.4:443, got %v", iter, gotOne)
		}
	}
}

func TestMakeAnyAddrPort(t *testing.T) {
	cases := []struct {
		name      string
		src       netip.AddrPort
		dst       netip.AddrPort
		want      netip.AddrPort
		wantValid bool
	}{
		{
			name:      "6to4",
			src:       netip.MustParseAddrPort("[fd66::1]:54321"),
			dst:       netip.MustParseAddrPort("1.2.3.4:443"),
			want:      netip.MustParseAddrPort("0.0.0.0:54321"),
			wantValid: true,
		},
		{
			name:      "4to6",
			src:       netip.MustParseAddrPort("10.111.222.1:12345"),
			dst:       netip.MustParseAddrPort("[2001:db8::1]:443"),
			want:      netip.MustParseAddrPort("[::]:12345"),
			wantValid: true,
		},
		{
			name:      "mapped_v4_dst",
			src:       netip.MustParseAddrPort("[fd66::1]:5555"),
			dst:       netip.MustParseAddrPort("[::ffff:1.2.3.4]:80"),
			want:      netip.MustParseAddrPort("0.0.0.0:5555"),
			wantValid: true,
		},
		{
			name:      "invalid_src",
			src:       netip.AddrPort{},
			dst:       netip.MustParseAddrPort("1.2.3.4:443"),
			wantValid: false,
		},
		{
			name:      "invalid_dst",
			src:       netip.MustParseAddrPort("10.0.0.1:1234"),
			dst:       netip.AddrPort{},
			wantValid: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := makeAnyAddrPort(tc.src, tc.dst)
			if got.IsValid() != tc.wantValid {
				t.Fatalf("IsValid()=%v, want %v (got %v)", got.IsValid(), tc.wantValid, got)
			}
			if tc.wantValid && got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestMaybeReplaceDest(t *testing.T) {
	saveRoutingGlobals(t)
	h := &baseHandler{proto: "tcp", resolver: &fakeRoutingResolver{}}

	t.Run("valid_ip_replaces_keeping_port", func(t *testing.T) {
		target := netip.MustParseAddrPort("1.2.3.4:8443")
		res := &Mark{CID: "c1", IP: "8.8.8.8"}
		if !h.maybeReplaceDest(res, &target) {
			t.Fatalf("expected true")
		}
		if target != netip.MustParseAddrPort("8.8.8.8:8443") {
			t.Fatalf("got %v, want 8.8.8.8:8443", target)
		}
	})

	t.Run("mapped_v4_in_v6_unmapped", func(t *testing.T) {
		target := netip.MustParseAddrPort("[2001:db8::1]:443")
		res := &Mark{CID: "c2", IP: "::ffff:8.8.4.4"}
		if !h.maybeReplaceDest(res, &target) {
			t.Fatalf("expected true")
		}
		if target.Addr().Is4In6() || target != netip.MustParseAddrPort("8.8.4.4:443") {
			t.Fatalf("expected unmapped 8.8.4.4:443, got %v", target)
		}
	})

	t.Run("invalid_inputs_return_false_untouched", func(t *testing.T) {
		orig := netip.MustParseAddrPort("1.2.3.4:443")
		for _, tc := range []struct {
			name string
			res  *Mark
		}{
			{"nil_mark", nil},
			{"empty_ip", &Mark{IP: ""}},
			{"invalid_ip", &Mark{IP: "not-an-ip"}},
			{"unspecified_v4", &Mark{IP: "0.0.0.0"}},
			{"unspecified_v6", &Mark{IP: "::"}},
		} {
			target := orig
			if h.maybeReplaceDest(tc.res, &target) {
				t.Fatalf("%s: expected false", tc.name)
			}
			if target != orig {
				t.Fatalf("%s: target mutated to %v", tc.name, target)
			}
		}
		if h.maybeReplaceDest(&Mark{IP: "8.8.8.8"}, nil) {
			t.Fatalf("nil target: expected false")
		}
	})

	t.Run("pipeline_overrides_stale_realips_with_undidAlg_and_only6", func(t *testing.T) {
		dialers.IPProtos(settings.IP6)
		settings.PtMode.Store(settings.PtModeAuto)

		target := netip.MustParseAddrPort("10.0.0.1:443")
		realips := "9.9.9.9"
		undidAlg := true
		res := &Mark{CID: "c3", IP: "8.8.8.8"}

		if h.maybeReplaceDest(res, &target) {
			realips = target.Addr().String()
			undidAlg = false
		}
		if undidAlg {
			t.Fatalf("expected undidAlg reset to false after maybeReplaceDest")
		}

		filtered, _, _ := h.filterFamilyForDialingWithFailSafe(realips)
		actual := makeIPPorts(h.resolver, filtered, target, !undidAlg, 0)

		want6 := netip.MustParseAddrPort("[64:ff9b::8.8.8.8]:443")
		want4 := netip.MustParseAddrPort("8.8.8.8:443")
		if len(actual) != 2 || actual[0] != want6 || actual[1] != want4 {
			t.Fatalf("expected [%v %v], got %v", want6, want4, actual)
		}
		for _, ap := range actual {
			if ap.Addr() == netip.MustParseAddr("9.9.9.9") {
				t.Fatalf("stale realip 9.9.9.9 leaked into actualTargets: %v", actual)
			}
		}
	})
}

func TestUdpDialBindCrossFamilyAndFallback(t *testing.T) {
	src6 := netip.MustParseAddrPort("[fd66::1]:51234")
	dst4 := netip.MustParseAddrPort("1.2.3.4:443")

	t.Run("dialbind_uses_v4_anyaddr_and_succeeds", func(t *testing.T) {
		d := &fakeRoutingDialer{
			dialBindFn: func(network, local, remote string) (protect.Conn, error) {
				return dummyProtectConn{}, nil
			},
		}
		px := &fakeRoutingProxy{id: "wg0", dialer: d}

		pc, err := dialUDPTarget(px, "cid1", "wg0", src6, dst4, true)
		if err != nil || pc == nil {
			t.Fatalf("expected DialBind success, got pc=%v err=%v", pc, err)
		}
		if d.dialBindCalls.Load() != 1 || d.dialCalls.Load() != 0 {
			t.Fatalf("expected 1 DialBind and 0 Dial calls, got bind=%d dial=%d", d.dialBindCalls.Load(), d.dialCalls.Load())
		}
		if d.lastLocal != "0.0.0.0:51234" {
			t.Fatalf("expected DialBind local=0.0.0.0:51234 (not [::]:51234), got %q", d.lastLocal)
		}
		if d.lastRemote != "1.2.3.4:443" {
			t.Fatalf("expected DialBind remote=1.2.3.4:443, got %q", d.lastRemote)
		}
	})

	t.Run("dialbind_error_falls_back_to_dial", func(t *testing.T) {
		d := &fakeRoutingDialer{
			dialBindFn: func(network, local, remote string) (protect.Conn, error) {
				return nil, errors.New("bind failed")
			},
			dialFn: func(network, addr string) (protect.Conn, error) {
				return dummyProtectConn{}, nil
			},
		}
		px := &fakeRoutingProxy{id: "wg0", dialer: d}

		pc, err := dialUDPTarget(px, "cid2", "wg0", src6, dst4, true)
		if err != nil || pc == nil {
			t.Fatalf("expected fallback Dial success, got pc=%v err=%v", pc, err)
		}
		if d.dialBindCalls.Load() != 1 || d.dialCalls.Load() != 1 {
			t.Fatalf("expected 1 DialBind and 1 Dial call, got bind=%d dial=%d", d.dialBindCalls.Load(), d.dialCalls.Load())
		}
		if d.lastLocal != "0.0.0.0:51234" {
			t.Fatalf("expected DialBind local=0.0.0.0:51234, got %q", d.lastLocal)
		}
		if d.lastNet != "udp" || d.lastRemote != "1.2.3.4:443" {
			t.Fatalf("expected fallback Dial(\"udp\", \"1.2.3.4:443\"), got (%q, %q)", d.lastNet, d.lastRemote)
		}
	})
}

func TestTcpErrOnNoRoutePerDstipp(t *testing.T) {
	saveRoutingGlobals(t)
	settings.PortForward.Store(false)
	settings.EndpointIndependentMapping.Store(false)

	src := netip.MustParseAddrPort("[fd66::1]:50000")
	dst6 := netip.MustParseAddrPort("[2001:db8::1]:443")
	dst4 := netip.MustParseAddrPort("1.2.3.4:443")
	sentinelDialErr := errors.New("dial invoked")

	t.Run("errOnNoRoute_true_no_route_returns_early_without_dial", func(t *testing.T) {
		r := &fakeRoutingRouter{containsRet: false}
		d := &fakeRoutingDialer{
			dialFn: func(network, addr string) (protect.Conn, error) {
				return nil, sentinelDialErr
			},
		}
		px := &fakeRoutingProxy{id: "wg0", dialer: d, router: r}
		h := &tcpHandler{baseHandler: newBaseHandler(context.Background(), dnsx.NetTypeTCP, &fakeRoutingResolver{}, nil, nooplistener)}
		smm := tcpSummary("cid-noroute", "1000", src.Addr(), dst6.Addr())

		cont, err := h.handle(px, nil, src, dst6, true, smm)
		if !cont || err == nil {
			t.Fatalf("expected cont=true and non-nil error on no-route, got cont=%v err=%v", cont, err)
		}
		if r.containsCalls.Load() != 1 || r.lastPrefix != dst6.String() {
			t.Fatalf("expected Router.Contains called once with %q, got calls=%d prefix=%q", dst6.String(), r.containsCalls.Load(), r.lastPrefix)
		}
		if d.dialCalls.Load() != 0 || d.dialBindCalls.Load() != 0 {
			t.Fatalf("expected zero dial attempts on no-route, got dial=%d bind=%d", d.dialCalls.Load(), d.dialBindCalls.Load())
		}
	})

	t.Run("errOnNoRoute_false_proceeds_to_dial", func(t *testing.T) {
		r := &fakeRoutingRouter{containsRet: false}
		d := &fakeRoutingDialer{
			dialFn: func(network, addr string) (protect.Conn, error) {
				return nil, sentinelDialErr
			},
		}
		px := &fakeRoutingProxy{id: "wg0", dialer: d, router: r}
		h := &tcpHandler{baseHandler: newBaseHandler(context.Background(), dnsx.NetTypeTCP, &fakeRoutingResolver{}, nil, nooplistener)}
		smm := tcpSummary("cid-dial", "1000", src.Addr(), dst4.Addr())

		cont, err := h.handle(px, nil, src, dst4, false, smm)
		if !cont || !errors.Is(err, sentinelDialErr) {
			t.Fatalf("expected cont=true and sentinelDialErr, got cont=%v err=%v", cont, err)
		}
		if r.containsCalls.Load() != 0 {
			t.Fatalf("expected Router.Contains not called when errOnNoRoute=false, got %d", r.containsCalls.Load())
		}
		if d.dialCalls.Load() != 1 {
			t.Fatalf("expected Dial called once, got %d", d.dialCalls.Load())
		}
	})

	t.Run("per_dstipp_happyeyeballs_condition", func(t *testing.T) {
		cases := []struct {
			name          string
			happyEyeballs bool
			dstipp        netip.AddrPort
			wantErrNoRt   bool
		}{
			{"he_true_v6", true, dst6, true},
			{"he_true_v4", true, dst4, false},
			{"he_true_mapped_v4", true, netip.MustParseAddrPort("[::ffff:1.2.3.4]:443"), false},
			{"he_false_v6", false, dst6, false},
			{"he_false_v4", false, dst4, false},
		}
		for _, tc := range cases {
			if tc.happyEyeballs {
				dialers.IPProtos(settings.IP46)
			} else {
				dialers.IPProtos(settings.IP4)
			}
			happyeyeballs := settings.HappyEyeballs()
			errOnNoRoute := happyeyeballs && tc.dstipp.Addr().Unmap().Is6()
			if errOnNoRoute != tc.wantErrNoRt {
				t.Fatalf("%s: got errOnNoRoute=%v, want %v", tc.name, errOnNoRoute, tc.wantErrNoRt)
			}
		}
	})
}

func TestPrePushGuards284(t *testing.T) {
	saveRoutingGlobals(t)

	t.Run("maybeReplaceDest_rejects_mapped_unspecified", func(t *testing.T) {
		h := &baseHandler{proto: "udp"}
		target := netip.MustParseAddrPort("1.1.1.1:53")
		if h.maybeReplaceDest(&Mark{CID: "c1", IP: "::ffff:0.0.0.0"}, &target) {
			t.Fatalf("expected ::ffff:0.0.0.0 to be rejected, target=%v", target)
		}
		if target != netip.MustParseAddrPort("1.1.1.1:53") {
			t.Fatalf("expected target unchanged, got %v", target)
		}
	})

	t.Run("typed_nil_resolver_no_panic", func(t *testing.T) {
		dialers.IPProtos(settings.IP6)
		settings.PtMode.Store(settings.PtModeAuto)
		var typedNil *fakeRoutingResolver
		orig := netip.MustParseAddrPort("1.1.1.1:443")
		_ = makeIPPorts(typedNil, []netip.Addr{orig.Addr()}, orig, true, 0)
		_, _, _ = filterFamilyForDialing(typedNil, "1.1.1.1")
	})

	t.Run("dialUDPTarget_guards_nil_proxy_and_dialer", func(t *testing.T) {
		src := netip.MustParseAddrPort("10.0.0.1:5000")
		dst := netip.MustParseAddrPort("1.1.1.1:53")
		var typedNilPx *fakeRoutingProxy
		if _, err := dialUDPTarget(typedNilPx, "c1", "wg0", src, dst, true); !errors.Is(err, errUdpSetupConn) {
			t.Fatalf("typed-nil proxy: got err=%v, want errUdpSetupConn", err)
		}
		nilDialerPx := &fakeRoutingProxy{id: "wg0", dialer: nil}
		if _, err := dialUDPTarget(nilDialerPx, "c2", "wg0", src, dst, true); !errors.Is(err, errUdpSetupConn) {
			t.Fatalf("nil dialer: got err=%v, want errUdpSetupConn", err)
		}
	})
}

type fakeRoutingIcmpResolver struct {
	fakeRoutingResolver
}

func (f *fakeRoutingIcmpResolver) Gateway() dnsx.Gateway { return nil }

type fakeRoutingIcmpProxyProvider struct {
	ipn.ProxyProvider
	lastDst netip.AddrPort
	calls   atomic.Int32
}

func (p *fakeRoutingIcmpProxyProvider) AutoActive() bool { return false }

func (p *fakeRoutingIcmpProxyProvider) ProxyTo(_ string, ipp netip.AddrPort, _, _ string, _ []string) (ipn.Proxy, error) {
	p.calls.Add(1)
	p.lastDst = ipp
	return nil, errors.New("stop before socket dial")
}

type fakeRoutingIcmpListener struct {
	Listener
	mark *Mark
}

func (l *fakeRoutingIcmpListener) Preflow(_ int32, _ int32, _, _, _ string) *PreMark {
	return &PreMark{UID: "unknown"}
}

func (l *fakeRoutingIcmpListener) Flow(_ int32, _ int32, _, _, _, _, _, _, _ string, _ bool) *Mark {
	return l.mark
}

func (l *fakeRoutingIcmpListener) Flowing(*Mark)     {}
func (l *fakeRoutingIcmpListener) Postflow(*FlowSummary) {}

func TestIcmpMarkIPOverrideAndFamilyFallback(t *testing.T) {
	saveRoutingGlobals(t)
	origBlock := settings.BlockMode.Load()
	origLoop := settings.Loopingback.Load()
	t.Cleanup(func() {
		settings.BlockMode.Store(origBlock)
		settings.Loopingback.Store(origLoop)
	})

	dialers.IPProtos(settings.IP6)
	settings.PtMode.Store(settings.PtModeAuto)
	settings.BlockMode.Store(settings.BlockModeFilter)
	settings.Loopingback.Store(false)

	src := netip.MustParseAddrPort("10.0.0.2:1234")
	origTarget := netip.MustParseAddrPort("1.2.3.4:0")
	overrideV4 := netip.MustParseAddrPort("8.8.8.8:0")

	t.Run("same_family_override_preserved_on_dns64_mismatch_fallback", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)

		px := &fakeRoutingIcmpProxyProvider{}
		l := &fakeRoutingIcmpListener{mark: &Mark{CID: "icmp-same", PIDCSV: ipn.Exit, IP: "8.8.8.8"}}
		h := NewICMPHandler(ctx, &fakeRoutingIcmpResolver{}, px, l).(*icmpHandler)

		_ = h.Ping([]byte{8, 0, 0, 0, 0, 0, 0, 0}, src, origTarget)
		if px.calls.Load() != 1 {
			t.Fatalf("expected ProxyTo called once, got %d", px.calls.Load())
		}
		if px.lastDst != overrideV4 {
			t.Fatalf("expected accepted same-family override %v, got %v", overrideV4, px.lastDst)
		}
	})

	t.Run("opposite_family_override_rejected_and_uses_origTarget", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)

		px := &fakeRoutingIcmpProxyProvider{}
		l := &fakeRoutingIcmpListener{mark: &Mark{CID: "icmp-cross", PIDCSV: ipn.Exit, IP: "2001:db8::99"}}
		h := NewICMPHandler(ctx, &fakeRoutingIcmpResolver{}, px, l).(*icmpHandler)

		_ = h.Ping([]byte{8, 0, 0, 0, 0, 0, 0, 0}, src, origTarget)
		if px.calls.Load() != 1 {
			t.Fatalf("expected ProxyTo called once, got %d", px.calls.Load())
		}
		if px.lastDst != origTarget {
			t.Fatalf("expected origTarget %v after rejecting opposite-family override, got %v", origTarget, px.lastDst)
		}
	})
}
