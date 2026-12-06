// Copyright (c) 2026 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package intra

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/celzero/firestack/intra/dialers"
	"github.com/celzero/firestack/intra/settings"
)

// fakeMuxPacketConn is an in-memory net.PacketConn whose ReadFrom blocks until
// Close is called so muxer.readers never spins or floods logs during unit tests.
type fakeMuxPacketConn struct {
	laddr  net.Addr
	closed chan struct{}
	once   sync.Once
}

func newFakeMuxPacketConn(network, addr string) *fakeMuxPacketConn {
	ipp := netip.MustParseAddrPort(addr)
	return &fakeMuxPacketConn{
		laddr:  net.UDPAddrFromAddrPort(ipp),
		closed: make(chan struct{}),
	}
}

func (f *fakeMuxPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	<-f.closed
	return 0, nil, net.ErrClosed
}

func (f *fakeMuxPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-f.closed:
		return 0, net.ErrClosed
	default:
		return len(p), nil
	}
}

func (f *fakeMuxPacketConn) Close() error {
	f.once.Do(func() { close(f.closed) })
	return nil
}

func (f *fakeMuxPacketConn) LocalAddr() net.Addr                { return f.laddr }
func (f *fakeMuxPacketConn) SetDeadline(t time.Time) error      { return nil }
func (f *fakeMuxPacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (f *fakeMuxPacketConn) SetWriteDeadline(t time.Time) error { return nil }

func noopMuxVendor(net.Conn, netip.AddrPort) error { return nil }

type mkCall struct {
	net string
	dst string
}

func TestMuxTableFamilyKeying(t *testing.T) {
	tbl := newMuxTable()
	t.Cleanup(tbl.reset)

	var calls []mkCall
	mk := func(network, dst string) (net.PacketConn, error) {
		calls = append(calls, mkCall{net: network, dst: dst})
		return newFakeMuxPacketConn(network, dst), nil
	}

	src := netip.MustParseAddrPort("10.111.222.1:5353")
	dst4a := netip.MustParseAddrPort("1.2.3.4:443")
	dst6 := netip.MustParseAddrPort("[2001:db8::1]:443")
	dst4b := netip.MustParseAddrPort("5.6.7.8:443")

	c1, err := tbl.associate("c1", "Exit", "10001", src, dst4a, mk, noopMuxVendor, false)
	if err != nil {
		t.Fatalf("associate v4 #1 failed: %v", err)
	}
	defer c1.Close()

	c2, err := tbl.associate("c2", "Exit", "10001", src, dst6, mk, noopMuxVendor, false)
	if err != nil {
		t.Fatalf("associate v6 failed: %v", err)
	}
	defer c2.Close()

	// Second IPv4 destination from the same src must reuse the IPv4 muxer.
	c3, err := tbl.associate("c3", "Exit", "10001", src, dst4b, mk, noopMuxVendor, false)
	if err != nil {
		t.Fatalf("associate v4 #2 failed: %v", err)
	}
	defer c3.Close()

	if len(calls) != 2 {
		t.Fatalf("mk call count = %d, want 2 (calls=%+v)", len(calls), calls)
	}
	if calls[0] != (mkCall{net: "udp4", dst: "0.0.0.0:0"}) {
		t.Fatalf("calls[0] = %+v, want {udp4 0.0.0.0:0}", calls[0])
	}
	if calls[1] != (mkCall{net: "udp6", dst: "[::]:0"}) {
		t.Fatalf("calls[1] = %+v, want {udp6 [::]:0}", calls[1])
	}
	if got := tbl.pid(src); got != "Exit" {
		t.Fatalf("pid(%s) = %q, want %q", src, got, "Exit")
	}
}

func TestMuxTableFamilyIgnoresDialersUse6(t *testing.T) {
	origProto := dialers.IPChanges().Load()
	t.Cleanup(func() { dialers.IPProtos(origProto) })

	tbl := newMuxTable()
	t.Cleanup(tbl.reset)

	var calls []mkCall
	mk := func(network, dst string) (net.PacketConn, error) {
		calls = append(calls, mkCall{net: network, dst: dst})
		return newFakeMuxPacketConn(network, dst), nil
	}

	src := netip.MustParseAddrPort("10.111.222.1:4000")
	dst4 := netip.MustParseAddrPort("9.9.9.9:53")
	dst6 := netip.MustParseAddrPort("[2620:fe::fe]:53")

	// Even in dual-stack IP46 (where dialers.Use6() is true), IPv4 dst must use udp4.
	dialers.IPProtos(settings.IP46)
	c1, err := tbl.associate("c1", "Base", "10001", src, dst4, mk, noopMuxVendor, false)
	if err != nil {
		t.Fatalf("associate v4 under IP46 failed: %v", err)
	}
	defer c1.Close()

	// Even in IP4 mode (where dialers.Use6() is false), IPv6 dst must use udp6.
	dialers.IPProtos(settings.IP4)
	c2, err := tbl.associate("c2", "Base", "10001", src, dst6, mk, noopMuxVendor, false)
	if err != nil {
		t.Fatalf("associate v6 under IP4 failed: %v", err)
	}
	defer c2.Close()

	if len(calls) != 2 {
		t.Fatalf("mk call count = %d, want 2", len(calls))
	}
	if calls[0] != (mkCall{net: "udp4", dst: "0.0.0.0:0"}) {
		t.Fatalf("calls[0] = %+v, want {udp4 0.0.0.0:0}", calls[0])
	}
	if calls[1] != (mkCall{net: "udp6", dst: "[::]:0"}) {
		t.Fatalf("calls[1] = %+v, want {udp6 [::]:0}", calls[1])
	}
}

func TestMuxTablePortFwdFallbackToPortZero(t *testing.T) {
	tbl := newMuxTable()
	t.Cleanup(tbl.reset)

	errBind := errors.New("bind failed")
	src := netip.MustParseAddrPort("10.111.222.1:5353")
	dst4 := netip.MustParseAddrPort("1.2.3.4:443")
	dst6 := netip.MustParseAddrPort("[2001:db8::1]:443")

	// portfwd v4: specific port fails -> falls back to 0.0.0.0:0
	var calls4 []mkCall
	mk4 := func(network, dst string) (net.PacketConn, error) {
		calls4 = append(calls4, mkCall{net: network, dst: dst})
		if dst == "0.0.0.0:5353" {
			return nil, errBind
		}
		return newFakeMuxPacketConn(network, dst), nil
	}
	c4, err := tbl.associate("c4", "WG1", "10001", src, dst4, mk4, noopMuxVendor, true)
	if err != nil {
		t.Fatalf("portfwd v4 fallback failed: %v", err)
	}
	defer c4.Close()
	if len(calls4) != 2 || calls4[0] != (mkCall{"udp4", "0.0.0.0:5353"}) || calls4[1] != (mkCall{"udp4", "0.0.0.0:0"}) {
		t.Fatalf("unexpected v4 fallback calls: %+v", calls4)
	}

	// portfwd v6: specific port fails -> falls back to [::]:0
	var calls6 []mkCall
	mk6 := func(network, dst string) (net.PacketConn, error) {
		calls6 = append(calls6, mkCall{net: network, dst: dst})
		if dst == "[::]:5353" {
			return nil, errBind
		}
		return newFakeMuxPacketConn(network, dst), nil
	}
	c6, err := tbl.associate("c6", "WG1", "10001", src, dst6, mk6, noopMuxVendor, true)
	if err != nil {
		t.Fatalf("portfwd v6 fallback failed: %v", err)
	}
	defer c6.Close()
	if len(calls6) != 2 || calls6[0] != (mkCall{"udp6", "[::]:5353"}) || calls6[1] != (mkCall{"udp6", "[::]:0"}) {
		t.Fatalf("unexpected v6 fallback calls: %+v", calls6)
	}

	// portfwd=false: failure on port 0 must not retry.
	var noRetryCalls int
	mkFail := func(network, dst string) (net.PacketConn, error) {
		noRetryCalls++
		return nil, errBind
	}
	if _, err := tbl.associate("c7", "WG2", "10001", src, dst4, mkFail, noopMuxVendor, false); !errors.Is(err, errBind) {
		t.Fatalf("portfwd=false err = %v, want %v", err, errBind)
	}
	if noRetryCalls != 1 {
		t.Fatalf("portfwd=false mk calls = %d, want 1", noRetryCalls)
	}

	// portfwd=true where both specific port and port 0 fail: 2 attempts, returns error.
	var bothFailCalls int
	mkBothFail := func(network, dst string) (net.PacketConn, error) {
		bothFailCalls++
		return nil, errBind
	}
	if _, err := tbl.associate("c8", "WG3", "10001", src, dst4, mkBothFail, noopMuxVendor, true); !errors.Is(err, errBind) {
		t.Fatalf("portfwd=true both fail err = %v, want %v", err, errBind)
	}
	if bothFailCalls != 2 {
		t.Fatalf("portfwd=true both fail mk calls = %d, want 2", bothFailCalls)
	}
}

func TestMuxTableResetDissociateNoClobber(t *testing.T) {
	tbl := newMuxTable()
	t.Cleanup(tbl.reset)

	var calls int
	mk := func(network, dst string) (net.PacketConn, error) {
		calls++
		return newFakeMuxPacketConn(network, dst), nil
	}

	src := netip.MustParseAddrPort("10.111.222.1:6000")
	dst4 := netip.MustParseAddrPort("1.1.1.1:53")

	c1, err := tbl.associate("c1", "Exit", "10001", src, dst4, mk, noopMuxVendor, false)
	if err != nil {
		t.Fatalf("associate gen0 failed: %v", err)
	}
	c1.Close()

	tbl.reset()

	c2, err := tbl.associate("c2", "Exit", "10001", src, dst4, mk, noopMuxVendor, false)
	if err != nil {
		t.Fatalf("associate gen1 failed: %v", err)
	}
	defer c2.Close()

	// Simulate a delayed dissociate callback from gen 0 firing after reset.
	tbl.dissociate("c1", "Exit", muxKey{src: src, is6: false}, 0)

	if got := tbl.pid(src); got != "Exit" {
		t.Fatalf("pid(%s) after stale dissociate = %q, want %q", src, got, "Exit")
	}

	c3, err := tbl.associate("c3", "Exit", "10001", src, dst4, mk, noopMuxVendor, false)
	if err != nil {
		t.Fatalf("associate gen1 reuse failed: %v", err)
	}
	defer c3.Close()
	if calls != 2 {
		t.Fatalf("mk calls = %d, want 2 (stale dissociate clobbered gen1 muxer)", calls)
	}
}

func TestMuxTableUidMismatchUnknownAllowed(t *testing.T) {
	tbl := newMuxTable()
	t.Cleanup(tbl.reset)

	mk := func(network, dst string) (net.PacketConn, error) {
		return newFakeMuxPacketConn(network, dst), nil
	}

	src := netip.MustParseAddrPort("10.111.222.1:7000")
	dst4 := netip.MustParseAddrPort("8.8.8.8:53")

	c1, err := tbl.associate("c1", "Exit", "10001", src, dst4, mk, noopMuxVendor, false)
	if err != nil {
		t.Fatalf("associate uid 10001 failed: %v", err)
	}
	defer c1.Close()

	c2, err := tbl.associate("c2", "Exit", UNKNOWN_UID_STR, src, dst4, mk, noopMuxVendor, false)
	if err != nil {
		t.Fatalf("associate UNKNOWN_UID_STR should be allowed, got: %v", err)
	}
	defer c2.Close()

	if _, err := tbl.associate("c3", "Exit", "10002", src, dst4, mk, noopMuxVendor, false); err == nil {
		t.Fatalf("associate uid 10002 succeeded, want uid mismatch error")
	}
}
