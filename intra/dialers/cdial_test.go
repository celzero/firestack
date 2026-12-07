// Copyright (c) 2024 RethinkDNS and its authors.
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package dialers

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/celzero/firestack/intra/protect"
	"github.com/celzero/firestack/intra/protect/ipmap"
	"github.com/celzero/firestack/intra/settings"
	"github.com/miekg/dns"
)

type mockIPMapper struct {
	lookupNetIP func(ctx context.Context, network, host, uid string, tids ...string) ([]netip.Addr, error)
}

func (m *mockIPMapper) Lookup(q *dns.Msg, uid string, tids ...string) (*dns.Msg, error) {
	return nil, errors.New("not implemented")
}

func (m *mockIPMapper) LookupNetIP(ctx context.Context, network, host, uid string, tids ...string) ([]netip.Addr, error) {
	if m.lookupNetIP != nil {
		return m.lookupNetIP(ctx, network, host, uid, tids...)
	}
	return nil, nil
}

func waitForConfirmed(t *testing.T, ips *ipmap.IPSet, want netip.Addr) {
	t.Helper()
	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		if ips.Confirmed() == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for Confirmed() == %s (got %s)", want, ips.Confirmed())
}

func TestReorderIPsConstrained(t *testing.T) {
	defer func() {
		IPProtos(settings.IP46)
		settings.PtMode.Store(settings.PtModeAuto)
	}()

	v4a := netip.MustParseAddr("192.0.2.1")
	v4b := netip.MustParseAddr("192.0.2.2")
	v6a := netip.MustParseAddr("2001:db8::1")
	v6b := netip.MustParseAddr("2001:db8::2")
	v4mapped := netip.MustParseAddr("::ffff:192.0.2.1")

	tests := []struct {
		name        string
		ipproto     string
		ptmode      int32
		ips         []netip.Addr
		exclude     netip.Addr
		network     string
		want        []netip.Addr
		wantFailOpn bool
	}{
		{
			name:        "tcp4_mixed",
			ipproto:     settings.IP46,
			ips:         []netip.Addr{v6a, v4a, v6b, v4b},
			network:     "tcp4",
			want:        []netip.Addr{v4a, v4b},
			wantFailOpn: false,
		},
		{
			name:        "udp4_mixed",
			ipproto:     settings.IP46,
			ips:         []netip.Addr{v6a, v4a},
			network:     "udp4",
			want:        []netip.Addr{v4a},
			wantFailOpn: false,
		},
		{
			name:        "ip4_mixed",
			ipproto:     settings.IP46,
			ips:         []netip.Addr{v6a, v4a},
			network:     "ip4",
			want:        []netip.Addr{v4a},
			wantFailOpn: false,
		},
		{
			name:        "tcp6_mixed",
			ipproto:     settings.IP46,
			ips:         []netip.Addr{v4a, v6a, v4b, v6b},
			network:     "tcp6",
			want:        []netip.Addr{v6a, v6b},
			wantFailOpn: false,
		},
		{
			name:        "udp6_mixed",
			ipproto:     settings.IP46,
			ips:         []netip.Addr{v4a, v6a},
			network:     "udp6",
			want:        []netip.Addr{v6a},
			wantFailOpn: false,
		},
		{
			name:        "ip6_mixed",
			ipproto:     settings.IP46,
			ips:         []netip.Addr{v4a, v6a},
			network:     "ip6",
			want:        []netip.Addr{v6a},
			wantFailOpn: false,
		},
		{
			name:        "tcp4_opposite_only",
			ipproto:     settings.IP46,
			ips:         []netip.Addr{v6a, v6b},
			network:     "tcp4",
			want:        nil,
			wantFailOpn: true,
		},
		{
			name:        "tcp6_opposite_only",
			ipproto:     settings.IP46,
			ips:         []netip.Addr{v4a, v4b},
			network:     "tcp6",
			want:        nil,
			wantFailOpn: true,
		},
		{
			name:        "tcp4_single_wrong_family",
			ipproto:     settings.IP46,
			ips:         []netip.Addr{v6a},
			network:     "tcp4",
			want:        nil,
			wantFailOpn: true,
		},
		{
			name:        "tcp6_single_wrong_family",
			ipproto:     settings.IP46,
			ips:         []netip.Addr{v4a},
			network:     "tcp6",
			want:        nil,
			wantFailOpn: true,
		},
		{
			name:        "tcp4_single_matching",
			ipproto:     settings.IP46,
			ips:         []netip.Addr{v4a},
			network:     "tcp4",
			want:        []netip.Addr{v4a},
			wantFailOpn: false,
		},
		{
			name:        "tcp6_single_matching",
			ipproto:     settings.IP46,
			ips:         []netip.Addr{v6a},
			network:     "tcp6",
			want:        []netip.Addr{v6a},
			wantFailOpn: false,
		},
		{
			name:        "v4mapped_matches_tcp4",
			ipproto:     settings.IP46,
			ips:         []netip.Addr{v4mapped, v6a},
			network:     "tcp4",
			want:        []netip.Addr{v4a},
			wantFailOpn: false,
		},
		{
			name:        "v4mapped_rejected_by_tcp6",
			ipproto:     settings.IP46,
			ips:         []netip.Addr{v4mapped},
			network:     "tcp6",
			want:        nil,
			wantFailOpn: true,
		},
		{
			name:        "alwaysExclude_drops_matching",
			ipproto:     settings.IP46,
			ips:         []netip.Addr{v4a, v4b, v6a},
			exclude:     v4mapped,
			network:     "tcp4",
			want:        []netip.Addr{v4b},
			wantFailOpn: false,
		},
		{
			name:        "tcp6_ignores_IP4_setting",
			ipproto:     settings.IP4,
			ptmode:      settings.PtModeForce64,
			ips:         []netip.Addr{v4a, v6a},
			network:     "tcp6",
			want:        []netip.Addr{v6a},
			wantFailOpn: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			IPProtos(tc.ipproto)
			settings.PtMode.Store(tc.ptmode)

			got, failOpen := reorderIPs(tc.ips, tc.exclude, tc.network)
			if failOpen != tc.wantFailOpn {
				t.Fatalf("failOpen = %v, want %v (got=%v)", failOpen, tc.wantFailOpn, got)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestReorderIPsUnconstrained(t *testing.T) {
	defer func() {
		IPProtos(settings.IP46)
		settings.PtMode.Store(settings.PtModeAuto)
	}()

	v4 := netip.MustParseAddr("192.0.2.1")
	v6 := netip.MustParseAddr("2001:db8::1")

	tests := []struct {
		name        string
		ipproto     string
		ptmode      int32
		ips         []netip.Addr
		network     string
		want        []netip.Addr
		wantFailOpn bool
	}{
		{
			name:        "tcp_IP4",
			ipproto:     settings.IP4,
			ptmode:      settings.PtModeAuto,
			ips:         []netip.Addr{v6, v4},
			network:     "tcp",
			want:        []netip.Addr{v4, v6},
			wantFailOpn: false,
		},
		{
			name:        "udp_IP6",
			ipproto:     settings.IP6,
			ptmode:      settings.PtModeAuto,
			ips:         []netip.Addr{v4, v6},
			network:     "udp",
			want:        []netip.Addr{v6, v4},
			wantFailOpn: false,
		},
		{
			name:        "tcp_IP46",
			ipproto:     settings.IP46,
			ptmode:      settings.PtModeAuto,
			ips:         []netip.Addr{v6, v4},
			network:     "tcp",
			want:        []netip.Addr{v6, v4},
			wantFailOpn: false,
		},
		{
			name:        "tcp_PtModeForce46",
			ipproto:     settings.IP4,
			ptmode:      settings.PtModeForce46,
			ips:         []netip.Addr{v4, v6},
			network:     "tcp",
			want:        []netip.Addr{v4, v6},
			wantFailOpn: false,
		},
		{
			name:        "tcp_PtModeForce64",
			ipproto:     settings.IP6,
			ptmode:      settings.PtModeForce64,
			ips:         []netip.Addr{v6, v4},
			network:     "tcp",
			want:        []netip.Addr{v6, v4},
			wantFailOpn: false,
		},
		{
			name:        "tcp_IP4_v6only_fails_open",
			ipproto:     settings.IP4,
			ptmode:      settings.PtModeAuto,
			ips:         []netip.Addr{v6},
			network:     "tcp",
			want:        []netip.Addr{v6},
			wantFailOpn: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			IPProtos(tc.ipproto)
			settings.PtMode.Store(tc.ptmode)

			got, failOpen := reorderIPs(tc.ips, netip.Addr{}, tc.network)
			if failOpen != tc.wantFailOpn {
				t.Fatalf("failOpen = %v, want %v (got=%v)", failOpen, tc.wantFailOpn, got)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCommondial2NetworkFiltering(t *testing.T) {
	origIPM := ipm
	defer func() {
		ipm = origIPM
		IPProtos(settings.IP46)
		settings.PtMode.Store(settings.PtModeAuto)
	}()

	IPProtos(settings.IP46)
	settings.PtMode.Store(settings.PtModeAuto)

	v4 := netip.MustParseAddr("192.0.2.10")
	v6 := netip.MustParseAddr("2001:db8::10")

	t.Run("confirmed_v6_skipped_on_tcp4_without_disconfirm", func(t *testing.T) {
		ipm = ipmap.NewIPMapFor(&mockIPMapper{})
		ips := ipm.AddMany("dual4.example.com", []netip.Addr{v6, v4})
		ips.Confirm(v6)
		waitForConfirmed(t, ips, v6)

		var dialed []netip.AddrPort
		connect := func(_ *protect.RDial, _ string, _, remote netip.AddrPort) (*net.TCPConn, error) {
			dialed = append(dialed, remote)
			return &net.TCPConn{}, nil
		}

		conn, err := commondial2[*protect.RDial, *net.TCPConn](nil, "tcp4", "", "dual4.example.com:443", connect)
		if err != nil || conn == nil {
			t.Fatalf("commondial2 failed: conn=%v err=%v", conn, err)
		}
		want := []netip.AddrPort{netip.AddrPortFrom(v4, 443)}
		if !slices.Equal(dialed, want) {
			t.Fatalf("dialed = %v, want %v", dialed, want)
		}
		if !slices.Contains(ips.Addrs(), v6) {
			t.Fatalf("v6 %s was unexpectedly removed from IPSet", v6)
		}
	})

	t.Run("confirmed_v4_skipped_on_tcp6", func(t *testing.T) {
		ipm = ipmap.NewIPMapFor(&mockIPMapper{})
		ips := ipm.AddMany("dual6.example.com", []netip.Addr{v4, v6})
		ips.Confirm(v4)
		waitForConfirmed(t, ips, v4)

		var dialed []netip.AddrPort
		connect := func(_ *protect.RDial, _ string, _, remote netip.AddrPort) (*net.TCPConn, error) {
			dialed = append(dialed, remote)
			return &net.TCPConn{}, nil
		}

		conn, err := commondial2[*protect.RDial, *net.TCPConn](nil, "tcp6", "", "dual6.example.com:443", connect)
		if err != nil || conn == nil {
			t.Fatalf("commondial2 failed: conn=%v err=%v", conn, err)
		}
		want := []netip.AddrPort{netip.AddrPortFrom(v6, 443)}
		if !slices.Equal(dialed, want) {
			t.Fatalf("dialed = %v, want %v", dialed, want)
		}
		if !slices.Contains(ips.Addrs(), v4) {
			t.Fatalf("v4 %s was unexpectedly removed from IPSet", v4)
		}
	})

	t.Run("aaaa_only_domain_on_tcp4_returns_errNoIps", func(t *testing.T) {
		ipm = ipmap.NewIPMapFor(&mockIPMapper{
			lookupNetIP: func(_ context.Context, _, _ string, _ string, _ ...string) ([]netip.Addr, error) {
				return []netip.Addr{v6}, nil
			},
		})
		ipm.AddMany("v6only.example.com", []netip.Addr{v6})

		var dialed []netip.AddrPort
		connect := func(_ *protect.RDial, _ string, _, remote netip.AddrPort) (*net.TCPConn, error) {
			dialed = append(dialed, remote)
			return &net.TCPConn{}, nil
		}

		conn, err := commondial2[*protect.RDial, *net.TCPConn](nil, "tcp4", "", "v6only.example.com:443", connect)
		if conn != nil {
			t.Fatalf("expected nil conn, got %v", conn)
		}
		if !errors.Is(err, errNoIps) {
			t.Fatalf("err = %v, want errors.Is(errNoIps)", err)
		}
		if len(dialed) != 0 {
			t.Fatalf("expected 0 dials, got %v", dialed)
		}
	})

	t.Run("literal_v6_on_tcp4_and_literal_v4_on_tcp6", func(t *testing.T) {
		ipm = ipmap.NewIPMapFor(&mockIPMapper{})

		for _, tc := range []struct {
			network string
			raddr   string
		}{
			{network: "tcp4", raddr: "[2001:db8::10]:443"},
			{network: "tcp6", raddr: "192.0.2.10:443"},
		} {
			var dialed []netip.AddrPort
			connect := func(_ *protect.RDial, _ string, _, remote netip.AddrPort) (*net.TCPConn, error) {
				dialed = append(dialed, remote)
				return &net.TCPConn{}, nil
			}
			conn, err := commondial2[*protect.RDial, *net.TCPConn](nil, tc.network, "", tc.raddr, connect)
			if conn != nil {
				t.Fatalf("%s %s: expected nil conn, got %v", tc.network, tc.raddr, conn)
			}
			if !errors.Is(err, errNoIps) {
				t.Fatalf("%s %s: err = %v, want errors.Is(errNoIps)", tc.network, tc.raddr, err)
			}
			if len(dialed) != 0 {
				t.Fatalf("%s %s: expected 0 dials, got %v", tc.network, tc.raddr, dialed)
			}
		}
	})

	t.Run("single_wrong_family_triggers_renew_and_succeeds", func(t *testing.T) {
		renewCalls := 0
		ipm = ipmap.NewIPMapFor(&mockIPMapper{
			lookupNetIP: func(_ context.Context, _, host, _ string, _ ...string) ([]netip.Addr, error) {
				if host == "renew.example.com" {
					renewCalls++
					return []netip.Addr{v4}, nil
				}
				return nil, nil
			},
		})
		ipm.AddMany("renew.example.com", []netip.Addr{v6})

		var dialed []netip.AddrPort
		connect := func(_ *protect.RDial, _ string, _, remote netip.AddrPort) (*net.TCPConn, error) {
			dialed = append(dialed, remote)
			return &net.TCPConn{}, nil
		}

		conn, err := commondial2[*protect.RDial, *net.TCPConn](nil, "tcp4", "", "renew.example.com:443", connect)
		if err != nil || conn == nil {
			t.Fatalf("commondial2 failed: conn=%v err=%v", conn, err)
		}
		if renewCalls == 0 {
			t.Fatalf("expected renew to be called")
		}
		want := []netip.AddrPort{netip.AddrPortFrom(v4, 443)}
		if !slices.Equal(dialed, want) {
			t.Fatalf("dialed = %v, want %v", dialed, want)
		}
	})
}
